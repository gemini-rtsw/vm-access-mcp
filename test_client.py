"""Call a running vm-access-mcp over HTTP, as an MCP client would.

    MCP_TOKEN=... python test_client.py https://<server>:8002/mcp <host> <path>

Lists the hosts, then runs ls, tail and cat on <path> (a file under the
host's read_paths and log_paths) and prints the results. If the server's
certificate comes from a CA your system does not trust (e.g. IT's internal
CA), set MCP_CA_FILE to that CA's PEM file.
"""

import asyncio
import json
import os
import ssl
import sys

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


async def main(url: str, host: str, path: str) -> None:
    headers = {"Authorization": f"Bearer {os.environ['MCP_TOKEN']}"}
    verify = ssl.create_default_context(cafile=os.environ.get("MCP_CA_FILE") or None)
    async with httpx.AsyncClient(headers=headers, timeout=60, verify=verify) as http:
        async with streamable_http_client(url, http_client=http) as (read, write, *_):
            async with ClientSession(read, write) as s:
                await s.initialize()
                tools = await s.list_tools()
                print("tools:", sorted(t.name for t in tools.tools))
                for name, args in [("list_hosts", {}),
                                   ("ls", {"host": host, "path": os.path.dirname(path)}),
                                   ("tail", {"host": host, "path": path, "lines": 3}),
                                   ("cat", {"host": host, "path": path, "max_bytes": 40}),
                                   ("host_info", {"host": host}),
                                   ("ps", {"host": host, "match": "sshd", "limit": 3}),
                                   ("systemctl_is_active", {"host": host, "units": ["sshd"]}),
                                   ("grep", {"host": host, "path": path, "pattern": "1", "max_count": 2}),
                                   ("cat", {"host": host, "path": "/etc/shadow"})]:
                    r = await s.call_tool(name, args)
                    body = r.structured_content if r.structured_content is not None else \
                        [c.text for c in r.content]
                    print(f"--- {name} {args} error={r.is_error}\n{json.dumps(body, indent=1)[:600]}")


if __name__ == "__main__":
    asyncio.run(main(*sys.argv[1:4]))
