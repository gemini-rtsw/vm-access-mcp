"""Run one allowlisted, read-only command on a VM over SSH.

This is the only code that talks to the VMs. Clients never send a command
line: server.py builds argv from fixed templates, and run() refuses any argv
whose program is not in ALLOWED. Each argument is shell-quoted, and paths are
limited to a safe character set before they get here, so nothing a client
sends can become shell syntax on the VM.

Paths are checked twice: as given, and again after `readlink -e` on the VM
resolves symlinks, so a link under /var/log cannot lead outside the allowed
directories. The real boundary is still the VM account: use one that can read
only what you would let anyone read.

Config (environment variables):
  CMD_TIMEOUT_S     default 20   connect + run, per command
  MAX_OUTPUT_BYTES  default 262144  stdout kept per command; the rest is cut
  MAX_CONCURRENT    default 5    SSH commands running at once, all clients
"""

import asyncio
import os
import posixpath
import re
import shlex
import sys
import time
from dataclasses import dataclass

import asyncssh
from mcp.server.mcpserver.exceptions import ToolError

from config import Host

# The whole command allowlist. Anything that writes is added here on purpose,
# with its own tool in server.py, never by loosening this check.
ALLOWED = frozenset({"ls", "cat", "tail", "readlink"})

SAFE_PATH = re.compile(r"/[A-Za-z0-9._/+@:,=-]*")

CMD_TIMEOUT_S = float(os.environ.get("CMD_TIMEOUT_S") or 20)
MAX_OUTPUT_BYTES = max(1024, int(os.environ.get("MAX_OUTPUT_BYTES") or 262144))
MAX_CONCURRENT = max(1, int(os.environ.get("MAX_CONCURRENT") or 5))

_slots = asyncio.Semaphore(MAX_CONCURRENT)

# asyncssh logs every connection and channel at INFO; our own log line per
# command (below) is the audit trail.
asyncssh.set_log_level("WARNING")


@dataclass
class Result:
    exit_status: int | None
    stdout: str
    stderr: str
    truncated: bool


def log(msg: str) -> None:
    print(f"{time.strftime('%Y-%m-%dT%H:%M:%S%z')} {msg}", file=sys.stderr, flush=True)


def clean_path(path: str) -> str:
    """An absolute, normalised path of safe characters, or a ToolError."""
    if not isinstance(path, str) or len(path) > 1024 or not SAFE_PATH.fullmatch(path):
        raise ToolError("path must be absolute and use only letters, digits and / . _ + @ : , = -")
    if ".." in path.split("/"):
        raise ToolError("path must not contain '..'")
    return re.sub("/+", "/", posixpath.normpath(path))


def under(path: str, roots: tuple[str, ...]) -> bool:
    return any(path == r or path.startswith(r.rstrip("/") + "/") for r in roots)


def check_allowed(path: str, roots: tuple[str, ...], what: str) -> str:
    path = clean_path(path)
    if not under(path, roots):
        raise ToolError(f"{path} is outside the paths {what} may use on this host: {list(roots)}")
    return path


async def _read_capped(stream, limit: int) -> tuple[bytes, bool]:
    buf = bytearray()
    while True:
        chunk = await stream.read(65536)
        if not chunk:
            return bytes(buf), False
        buf += chunk
        if len(buf) > limit:
            return bytes(buf[:limit]), True


async def _run(conn: asyncssh.SSHClientConnection, argv: list[str], limit: int) -> Result:
    if not argv or argv[0] not in ALLOWED:
        raise ToolError(f"command {argv[:1]} is not allowed")
    command = " ".join(shlex.quote(a) for a in argv)
    proc = await conn.create_process(command, encoding=None, stdin=asyncssh.DEVNULL)
    (out, cut), (err, _) = await asyncio.gather(
        _read_capped(proc.stdout, limit), _read_capped(proc.stderr, 8192))
    if cut:
        proc.close()       # stop the remote command; we have enough
        status = None
    else:
        status = (await proc.wait()).exit_status
    return Result(status, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"), cut)


def _connect(host: Host):
    return asyncssh.connect(
        host.hostname, port=host.port, username=host.user,
        client_keys=[host.key], known_hosts=host.known_hosts,
        config=None,               # ignore any ~/.ssh/config in the container
        agent_path=None, agent_forwarding=False, x11_forwarding=False,
        password=None, kbdint_auth=False, gss_auth=False,
        connect_timeout=CMD_TIMEOUT_S)


async def read_command(host: Host, path: str, roots: tuple[str, ...], what: str,
                       build_argv, limit: int = MAX_OUTPUT_BYTES) -> dict:
    """Resolve path on the VM, check it again, then run build_argv(resolved)."""
    try:
        path = check_allowed(path, roots, what)
    except ToolError as e:
        log(f"refused host={host.name} {what} path={path!r}: {e}")
        raise
    t0 = time.monotonic()
    try:
        await asyncio.wait_for(_slots.acquire(), CMD_TIMEOUT_S)
    except TimeoutError:
        raise ToolError("server busy: too many commands running; try again shortly") from None
    argv = None
    try:
        async with asyncio.timeout(CMD_TIMEOUT_S):
            async with _connect(host) as conn:
                r = await _run(conn, ["readlink", "-e", "--", path], 4096)
                if r.exit_status != 0:
                    raise ToolError(f"{path}: no such file or directory, or not accessible")
                resolved = r.stdout.rstrip("\n")
                if resolved != path:
                    try:
                        check_allowed(resolved, roots, what)
                    except ToolError as e:
                        log(f"refused host={host.name} {what} path={path!r} -> {resolved!r}")
                        raise ToolError(f"{path} resolves to {resolved}: {e}") from None
                argv = build_argv(resolved)
                r = await _run(conn, argv, limit)
    except TimeoutError:
        log(f"timeout host={host.name} path={path} argv={argv}")
        raise ToolError(f"command timed out after {CMD_TIMEOUT_S:g} s") from None
    except asyncssh.HostKeyNotVerifiable:
        log(f"HOST KEY MISMATCH host={host.name} ({host.hostname})")
        raise ToolError(f"{host.name}: host key does not match known_hosts; refusing to connect") from None
    except asyncssh.PermissionDenied:
        log(f"login refused host={host.name} user={host.user}")
        raise ToolError(f"{host.name}: login refused for {host.user}") from None
    except (OSError, asyncssh.Error) as e:
        log(f"ssh error host={host.name}: {e}")
        raise ToolError(f"{host.name}: cannot connect or run: {e}") from None
    except ToolError:
        raise
    except Exception as e:
        log(f"internal error host={host.name} argv={argv}: {type(e).__name__}: {e}")
        raise ToolError(f"internal error: {type(e).__name__}: {e}") from None
    finally:
        _slots.release()

    log(f"ran host={host.name} argv={argv} exit={r.exit_status} bytes={len(r.stdout)}"
        f"{' truncated' if r.truncated else ''} {time.monotonic() - t0:.1f}s")
    return {"host": host.name, "path": resolved, "command": " ".join(map(shlex.quote, argv)),
            "exit_status": r.exit_status, "output": r.stdout, "stderr": r.stderr,
            "truncated": r.truncated}
