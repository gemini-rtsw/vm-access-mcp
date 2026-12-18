"""vm-access-mcp: MCP server that runs read-only commands on VMs over SSH.

The server holds the SSH credentials (config.toml in the deployment
directory); clients only name a host and a path, and never see a key.

Tools (the whole allowlist; nothing here writes):
  list_hosts   the hosts and the paths each tool may use there
  ls           ls -la of a file or directory under read_paths
  cat          a file under read_paths (first max_bytes)
  tail         last lines of a file under log_paths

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
    "Read-only access to VMs over SSH: list_hosts, then ls, cat or tail. "
    "Paths are limited per host; list_hosts shows them. Nothing can write."))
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
