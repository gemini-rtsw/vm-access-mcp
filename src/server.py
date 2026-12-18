"""vm-access-mcp: MCP server that runs read-only commands on VMs over SSH.

The server holds the SSH credentials (config.toml in the deployment
directory); clients only name a host and a path, and never see a key.

Tools (the whole allowlist; nothing here writes, restarts or kills):
  list_hosts           the hosts and the paths each tool may use there
  ls, cat              a directory listing / a file under read_paths
  tail                 last lines of a file under log_paths
  head, wc, grep       a file (grep: or directory) under read_paths or log_paths
  host_info            uptime, hostname -f, uname -a, free -m
  df                   df -hPT and df -iP
  ps, top              processes (ps -eww, filtered here); one top -b -n 1
  ss                   listening sockets (ss -tulnp)
  who, last            current logins; recent logins and reboots
  systemctl_status     systemctl status <unit>; systemctl_is_active <units>
  journalctl           journal lines, bounded, by unit/time/priority/regex
  rpm_query            rpm -q <name>, or rpm -qa filtered here

Two ways to run it:
  python server.py          stdio, for local testing; no network port
  python server.py --http   Streamable HTTPS on $MCP_HOST:$MCP_PORT (default
                            0.0.0.0:8002), endpoint /mcp. Requires MCP_TOKEN
                            (clients send "Authorization: Bearer <token>") and
                            a TLS certificate and key: the token must never
                            cross the network in clear text.

Config (environment variables):
  VM_MCP_CONFIG      path of config.toml (default /config/config.toml)
  MCP_TOKEN          bearer token for --http (required)
  TLS_CERT_FILE      PEM certificate, server first then intermediates
                     (default /config/tls.crt)
  TLS_KEY_FILE       PEM private key, mode 600 (default /config/tls.key)
  ALLOW_PLAIN_HTTP   "1" serves plain HTTP instead: local development only
  MCP_ALLOWED_HOSTS  extra host names clients may use (space separated)
  CMD_TIMEOUT_S, MAX_OUTPUT_BYTES, MAX_CONCURRENT: see remote.py
"""

import argparse
import hmac
import os
import socket
import sys

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings

import config
import remote

MAX_TAIL_LINES = 5000

mcp = MCPServer("vm-access-mcp", instructions=(
    "Read-only access to VMs over SSH, for investigating problems. Start with "
    "list_hosts. Files: ls, cat, head, tail, wc, grep (paths limited per host; "
    "list_hosts shows them). System: host_info, df, ps, top, ss, who, last, "
    "systemctl_status, systemctl_is_active, journalctl, rpm_query. Nothing can "
    "write, restart or kill."))
HOSTS: dict[str, config.Host] = {}


def _host(name: str) -> config.Host:
    try:
        return HOSTS[name]
    except KeyError:
        raise ToolError(f"unknown host {name!r}; known: {sorted(HOSTS)}") from None


@mcp.tool()
def list_hosts() -> list[dict]:
    """List the VMs this server can reach, the login it uses, and the
    directories ls/cat (read_paths) and tail (log_paths) may look in."""
    return [h.public() for h in HOSTS.values()]


@mcp.tool()
async def ls(host: str, path: str) -> dict:
    """`ls -la` of an absolute path under the host's read_paths."""
    h = _host(host)
    return await remote.read_command(
        h, path, h.read_paths, "ls",
        lambda p: ["ls", "-la", "--time-style=long-iso", "--", p])


@mcp.tool()
async def cat(host: str, path: str, max_bytes: int = 65536) -> dict:
    """Contents of a file under the host's read_paths. Only the first
    max_bytes are returned (truncated=true if there was more)."""
    h = _host(host)
    limit = max(1, min(max_bytes, remote.MAX_OUTPUT_BYTES))
    return await remote.read_command(
        h, path, h.read_paths, "cat", lambda p: ["cat", "--", p], limit)


@mcp.tool()
async def tail(host: str, path: str, lines: int = 200) -> dict:
    """The last `lines` lines (at most 5000) of a log file under the host's
    log_paths. No follow mode."""
    h = _host(host)
    n = max(1, min(lines, MAX_TAIL_LINES))
    return await remote.read_command(
        h, path, h.log_paths, "tail", lambda p: ["tail", "-n", str(n), "--", p])


def _readable(h: config.Host) -> tuple[str, ...]:
    """head, wc and grep may read anything ls/cat or tail may read."""
    return tuple(dict.fromkeys(h.read_paths + h.log_paths))


@mcp.tool()
async def head(host: str, path: str, lines: int = 100) -> dict:
    """The first `lines` lines (at most 5000) of a file under the host's
    read_paths or log_paths."""
    h = _host(host)
    n = remote.clamp(lines, 1, MAX_TAIL_LINES)
    return await remote.read_command(
        h, path, _readable(h), "head", lambda p: ["head", "-n", str(n), "--", p])


@mcp.tool()
async def wc(host: str, path: str) -> dict:
    """Line and byte count of a file under the host's read_paths or log_paths."""
    h = _host(host)
    return await remote.read_command(
        h, path, _readable(h), "wc", lambda p: ["wc", "-l", "-c", "--", p])


@mcp.tool()
async def grep(host: str, path: str, pattern: str, regex: bool = False,
               ignore_case: bool = False, recursive: bool = False, max_count: int = 200) -> dict:
    """Matching lines, with line numbers, in a file (or with recursive=true a
    directory) under the host's read_paths or log_paths. pattern is a plain
    string unless regex=true (extended regex). At most max_count matches
    (max 5000) per file; binary files are skipped; symlinks inside a
    directory are not followed."""
    h = _host(host)
    pattern = remote.clean_text(pattern, "pattern")
    flags = ["-n", "-H", "-I", "--color=never", "-m", str(remote.clamp(max_count, 1, MAX_TAIL_LINES)),
             "-E" if regex else "-F"]
    flags += ["-i"] if ignore_case else []
    flags += ["-r"] if recursive else []
    return await remote.read_command(
        h, path, _readable(h), "grep", lambda p: ["grep", *flags, "-e", pattern, "--", p])


@mcp.tool()
async def host_info(host: str) -> dict:
    """uptime (load), hostname -f, uname -a and free -m in one call."""
    return await remote.commands(_host(host), [
        ["uptime"], ["hostname", "-f"], ["uname", "-a"], ["free", "-m"]])


@mcp.tool()
async def df(host: str) -> dict:
    """Disk use of every mounted filesystem (df -hPT) and inodes (df -iP)."""
    return await remote.commands(_host(host), [["df", "-hPT"], ["df", "-iP"]])


@mcp.tool()
async def ps(host: str, match: str | None = None, limit: int = 200) -> dict:
    """Processes, highest CPU first: pid, ppid, user, state, elapsed time,
    %cpu, %mem, RSS (KiB) and the full command line. match keeps only lines
    containing that text (case-insensitive); at most `limit` lines (max 2000)."""
    h = _host(host)
    n = remote.clamp(limit, 1, 2000)
    needle = remote.clean_text(match, "match").lower() if match else None
    r = await remote.command(h, ["ps", "-eww", "-o", "pid,ppid,user,stat,etime,pcpu,pmem,rss,args",
                                 "--sort=-pcpu"])
    lines = r["output"].splitlines()
    head_line, rows = lines[:1], lines[1:]
    if needle:
        rows = [ln for ln in rows if needle in ln.lower()]
    r["matched"] = len(rows)
    r["output"] = "\n".join(head_line + rows[:n]) + "\n"
    r["truncated"] = r["truncated"] or len(rows) > n
    return r


@mcp.tool()
async def top(host: str, limit: int = 40) -> dict:
    """One batch-mode snapshot of top (top -b -n 1): load, CPU, memory and
    the `limit` busiest processes (max 500)."""
    n = remote.clamp(limit, 1, 500)
    r = await remote.command(_host(host), ["top", "-b", "-n", "1", "-w", "200"])
    lines = r["output"].splitlines()
    # summary block, blank line, column header, then processes
    keep = next((i for i, ln in enumerate(lines) if ln.lstrip().startswith("PID")), 0) + 1 + n
    r["truncated"] = r["truncated"] or len(lines) > keep
    r["output"] = "\n".join(lines[:keep]) + "\n"
    return r


@mcp.tool()
async def systemctl_status(host: str, unit: str, lines: int = 20) -> dict:
    """systemctl status of one unit, with its last `lines` journal lines
    (max 200; the VM login may need the systemd-journal group to see them).
    Read-only: there is no start, stop or restart."""
    unit = remote.clean_unit(unit)
    n = remote.clamp(lines, 0, 200)
    return await remote.command(_host(host), [
        "systemctl", "status", "--no-pager", "--full", f"--lines={n}", "--", unit])


@mcp.tool()
async def systemctl_is_active(host: str, units: list[str]) -> dict:
    """active / inactive / failed for each unit (up to 50)."""
    if not units or len(units) > 50:
        raise ToolError("give 1 to 50 unit names")
    names = [remote.clean_unit(u) for u in units]
    r = await remote.command(_host(host), ["systemctl", "is-active", "--", *names])
    r["states"] = dict(zip(names, r["output"].split()))
    return r


@mcp.tool()
async def journalctl(host: str, unit: str | None = None, lines: int = 200,
                     since: str | None = None, until: str | None = None,
                     priority: str | None = None, grep: str | None = None,
                     kernel: bool = False) -> dict:
    """The last `lines` journal entries (max 5000), oldest first, optionally
    for one unit, a time range (since/until: YYYY-MM-DD[ HH:MM[:SS]], -2h,
    -30min, today, yesterday), a highest priority (emerg..debug), a regex
    (grep, case-insensitive if all lower case) or kernel messages only.
    The VM login needs the systemd-journal group to see system logs."""
    h = _host(host)
    argv = ["journalctl", "--no-pager", "-o", "short-iso", "-n", str(remote.clamp(lines, 1, MAX_TAIL_LINES))]
    if unit:
        argv += [f"--unit={remote.clean_unit(unit)}"]
    if since:
        argv += [f"--since={remote.clean_time(since, 'since')}"]
    if until:
        argv += [f"--until={remote.clean_time(until, 'until')}"]
    if priority:
        if priority not in remote.PRIORITIES:
            raise ToolError(f"priority must be one of {list(remote.PRIORITIES)}")
        argv += [f"--priority={priority}"]
    if grep:
        argv += [f"--grep={remote.clean_text(grep, 'grep')}"]
    if kernel:
        argv += ["--dmesg"]
    return await remote.command(h, argv)


@mcp.tool()
async def ss(host: str) -> dict:
    """Listening TCP and UDP sockets (ss -tulnp). Process names show only for
    processes of the VM login's own user; others need root, which this
    server does not have."""
    return await remote.command(_host(host), ["ss", "-tulnp"])


@mcp.tool()
async def who(host: str) -> dict:
    """Who is logged in now (who -H) and since when."""
    return await remote.command(_host(host), ["who", "-H"])


@mcp.tool()
async def last(host: str, limit: int = 50) -> dict:
    """The most recent logins and reboots (last -F -w), at most `limit` (max 500)."""
    n = remote.clamp(limit, 1, 500)
    return await remote.command(_host(host), ["last", "-F", "-w", "-n", str(n)])


@mcp.tool()
async def rpm_query(host: str, package: str | None = None, match: str | None = None) -> dict:
    """Installed RPM versions: one package by name (rpm -q), or with no
    package every installed RPM with its install date, optionally only
    those whose name contains `match`."""
    h = _host(host)
    if package:
        return await remote.command(h, ["rpm", "-q", "--", remote.clean_package(package)])
    needle = remote.clean_text(match, "match").lower() if match else None
    r = await remote.command(h, ["rpm", "-qa", "--qf", "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}  %{INSTALLTIME:date}\\n"])
    rows = sorted(r["output"].splitlines())
    if needle:
        rows = [ln for ln in rows if needle in ln.split()[0].lower()]
    r["output"] = "\n".join(rows) + "\n"
    return r


class BearerAuth:
    """ASGI wrapper: every HTTP request needs Authorization: Bearer <token>."""

    def __init__(self, app, token: str):
        self.app, self.expected = app, f"Bearer {token}".encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            got = dict(scope.get("headers") or []).get(b"authorization", b"")
            if not hmac.compare_digest(got, self.expected):
                remote.log(f"refused request without a valid token from {scope.get('client')}")
                await send({"type": "http.response.start", "status": 401,
                            "headers": [(b"content-type", b"text/plain"),
                                        (b"www-authenticate", b"Bearer")]})
                await send({"type": "http.response.body", "body": b"unauthorized\n"})
                return
        await self.app(scope, receive, send)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--http", action="store_true", help="serve Streamable HTTP instead of stdio")
    parser.add_argument("--host", default=os.environ.get("MCP_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("MCP_PORT", "8002")))
    parser.add_argument("--config", default=os.environ.get("VM_MCP_CONFIG", "/config/config.toml"))
    args = parser.parse_args()

    try:
        HOSTS.update(config.load(args.config))
    except (config.ConfigError, OSError) as e:
        sys.exit(f"vm-access-mcp: config {args.config}: {e}")
    remote.log(f"loaded {len(HOSTS)} host(s): {', '.join(sorted(HOSTS))}")

    if not args.http:
        mcp.run()
        return

    token = os.environ.get("MCP_TOKEN", "")
    if len(token) < 32:
        sys.exit("vm-access-mcp: set MCP_TOKEN (at least 32 characters, e.g. `openssl rand -hex 32`)")

    # Only accept requests addressed to this machine by name (DNS-rebinding guard).
    fqdn, host = socket.getfqdn(), socket.gethostname()
    names = [fqdn, host, fqdn.split(".")[0], host.split(".")[0], "localhost", "127.0.0.1"]
    names += os.environ.get("MCP_ALLOWED_HOSTS", "").split()
    names = list(dict.fromkeys(n for n in names if n))
    security = TransportSecuritySettings(
        allowed_hosts=[f"{n}:*" for n in names],
        allowed_origins=[f"{s}://{n}:*" for n in names for s in ("https", "http")],
    )
    app = mcp.streamable_http_app(transport_security=security, host=args.host)

    tls = {}
    if os.environ.get("ALLOW_PLAIN_HTTP") == "1":
        remote.log("WARNING: plain HTTP (ALLOW_PLAIN_HTTP=1); the token crosses the network in clear text")
    else:
        tls = tls_files(os.environ.get("TLS_CERT_FILE", "/config/tls.crt"),
                        os.environ.get("TLS_KEY_FILE", "/config/tls.key"), names)

    import uvicorn
    uvicorn.run(BearerAuth(app, token), host=args.host, port=args.port, **tls)


def tls_files(cert: str, key: str, names: list[str]) -> dict:
    """Check the certificate and key before serving, so a bad pair fails at
    start with a clear message rather than on the first client handshake."""
    import datetime
    import ssl

    from cryptography import x509

    try:
        config.check_private(key)
        ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(cert, key)
        with open(cert, "rb") as f:
            leaf = x509.load_pem_x509_certificate(f.read())
    except (config.ConfigError, OSError, ssl.SSLError, ValueError) as e:
        sys.exit(f"vm-access-mcp: TLS certificate {cert} / key {key}: {e}")

    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        dns = san.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        dns = []
    left = leaf.not_valid_after_utc - datetime.datetime.now(datetime.timezone.utc)
    remote.log(f"TLS certificate {leaf.subject.rfc4514_string()} names {dns} "
               f"valid until {leaf.not_valid_after_utc:%Y-%m-%d} ({left.days} days)")
    if left.days < 0:
        sys.exit(f"vm-access-mcp: TLS certificate {cert} expired on {leaf.not_valid_after_utc:%Y-%m-%d}")
    if left.days < 30:
        remote.log(f"WARNING: TLS certificate expires in {left.days} days; ask IT for a new one")
    if not set(dns) & set(names):
        remote.log(f"WARNING: the certificate names {dns} include none of this host's names {names}; "
                   "clients will reject it unless they use a name it lists (add that name to MCP_ALLOWED_HOSTS)")
    return {"ssl_certfile": cert, "ssl_keyfile": key}


if __name__ == "__main__":
    main()
