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
# with its own tool in server.py, never by loosening this check. Every one
# of these only reads, with the fixed arguments server.py gives it; the few
# that could change state with other arguments are pinned in _read_only().
ALLOWED = frozenset({
    "ls", "cat", "tail", "head", "wc", "grep", "readlink",
    "ps", "top", "uptime", "hostname", "uname", "free", "df",
    "systemctl", "journalctl", "ss", "who", "last", "rpm",
})

# The only journalctl options server.py may use (all read-only).
_JOURNAL_FLAGS = ("--no-pager", "--dmesg")
_JOURNAL_VALUES = ("--unit=", "--since=", "--until=", "--priority=", "--grep=")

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


UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9@._:-]{0,254}")
PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~^-]{0,254}")
SINCE = re.compile(r"\d{4}-\d{2}-\d{2}( \d{2}:\d{2}(:\d{2})?)?|-\d{1,5}(s|min|h|d)|now|today|yesterday")
PRIORITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")


def clean_unit(unit: str) -> str:
    if not isinstance(unit, str) or not UNIT.fullmatch(unit):
        raise ToolError("unit must be a plain unit name such as sshd or sshd.service (no globs)")
    return unit


def clean_package(name: str) -> str:
    if not isinstance(name, str) or not PACKAGE.fullmatch(name):
        raise ToolError("package must be a plain RPM name or NVR")
    return name


def clean_time(t: str, what: str) -> str:
    if not isinstance(t, str) or not SINCE.fullmatch(t):
        raise ToolError(f"{what} must be YYYY-MM-DD[ HH:MM[:SS]], -<n>s|min|h|d, now, today or yesterday")
    return t


def clean_text(text: str, what: str) -> str:
    """A search string: passed as one quoted argument, so only length and
    control characters need limiting."""
    if not isinstance(text, str) or not 0 < len(text) <= 256 or any(ord(c) < 32 for c in text):
        raise ToolError(f"{what} must be 1-256 characters with no control characters")
    return text


def clamp(n: int, lo: int, hi: int) -> int:
    return max(lo, min(int(n), hi))


async def _read_capped(stream, limit: int) -> tuple[bytes, bool]:
    buf = bytearray()
    while True:
        chunk = await stream.read(65536)
        if not chunk:
            return bytes(buf), False
        buf += chunk
        if len(buf) > limit:
            return bytes(buf[:limit]), True


def _read_only(argv: list[str]) -> bool:
    """Second check, independent of server.py: the program is allowlisted and
    its arguments are the read-only form."""
    if not argv or argv[0] not in ALLOWED:
        return False
    prog, args = argv[0], argv[1:]
    if prog == "systemctl":
        return bool(args) and args[0] in ("status", "is-active")
    if prog == "rpm":
        return bool(args) and args[0] in ("-q", "-qa")
    if prog == "hostname":
        return args in ([], ["-f"])
    if prog == "top":
        return "-b" in args and "-n" in args
    if prog == "journalctl":
        it = iter(args)
        for a in it:
            if a in _JOURNAL_FLAGS or a.startswith(_JOURNAL_VALUES):
                continue
            if a == "-o" and next(it, None) == "short-iso":
                continue
            if a == "-n" and (next(it, None) or "x").isdigit():
                continue
            return False
        return True
    return True


async def _run(conn: asyncssh.SSHClientConnection, argv: list[str], limit: int) -> Result:
    if not _read_only(argv):
        raise ToolError(f"command {argv[:2]} is not allowed")
    # coreutils timeout on the VM ends the command there too, even if our
    # side has already given up (a slow grep -r must not keep running).
    remote_s = max(1, int(CMD_TIMEOUT_S) - 1)
    command = f"timeout -k 2 {remote_s} " + " ".join(shlex.quote(a) for a in argv)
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


async def _on_host(host: Host, what: str, steps):
    """Run `await steps(conn)` on one SSH connection to host, inside the
    concurrency limit and timeout, turning SSH failures into ToolErrors.
    steps returns (argv, Result) for the audit log."""
    t0 = time.monotonic()
    try:
        await asyncio.wait_for(_slots.acquire(), CMD_TIMEOUT_S)
    except TimeoutError:
        raise ToolError("server busy: too many commands running; try again shortly") from None
    argv = None
    try:
        async with asyncio.timeout(CMD_TIMEOUT_S):
            async with _connect(host) as conn:
                argv, r = await steps(conn)
    except TimeoutError:
        log(f"timeout host={host.name} {what}")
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
        log(f"internal error host={host.name} {what}: {type(e).__name__}: {e}")
        raise ToolError(f"internal error: {type(e).__name__}: {e}") from None
    finally:
        _slots.release()
    log(f"ran host={host.name} argv={argv} exit={r.exit_status} bytes={len(r.stdout)}"
        f"{' truncated' if r.truncated else ''} {time.monotonic() - t0:.1f}s")
    return argv, r


def _reply(host: Host, argv: list[str], r: Result, **extra) -> dict:
    return {"host": host.name, **extra, "command": " ".join(map(shlex.quote, argv)),
            "exit_status": r.exit_status, "output": r.stdout, "stderr": r.stderr,
            "truncated": r.truncated}


async def read_command(host: Host, path: str, roots: tuple[str, ...], what: str,
                       build_argv, limit: int = MAX_OUTPUT_BYTES) -> dict:
    """Resolve path on the VM, check it again, then run build_argv(resolved)."""
    try:
        path = check_allowed(path, roots, what)
    except ToolError as e:
        log(f"refused host={host.name} {what} path={path!r}: {e}")
        raise
    resolved = path

    async def steps(conn):
        nonlocal resolved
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
        return argv, await _run(conn, argv, limit)

    argv, r = await _on_host(host, f"{what} path={path}", steps)
    return _reply(host, argv, r, path=resolved)


async def command(host: Host, argv: list[str], limit: int = MAX_OUTPUT_BYTES) -> dict:
    """Run one argv built by server.py from validated arguments; no paths."""
    async def steps(conn):
        return argv, await _run(conn, argv, limit)

    argv, r = await _on_host(host, argv[0], steps)
    return _reply(host, argv, r)


async def commands(host: Host, argvs: list[list[str]], limit: int = 65536) -> dict:
    """Run several fixed argvs on one connection; one result per command."""
    out = []

    async def steps(conn):
        for argv in argvs:
            r = await _run(conn, argv, limit)
            out.append({"command": " ".join(map(shlex.quote, argv)), "exit_status": r.exit_status,
                        "output": r.stdout, "stderr": r.stderr, "truncated": r.truncated})
        return [a[0] for a in argvs], r

    await _on_host(host, "+".join(a[0] for a in argvs), steps)
    return {"host": host.name, "results": out}
