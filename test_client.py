"""Call a running vm-access-mcp over HTTP, as an MCP client would.

    MCP_TOKEN=... python test_client.py http://<server>:8002/mcp <host> <path>

Lists the hosts, then runs ls, tail and cat on <path> (a file under the
host's read_paths and log_paths) and prints the results.
"""

import asyncio
import json
import os
import sys

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


async def main(url: str, host: str, path: str) -> None:
    headers = {"Authorization": f"Bearer {os.environ['MCP_TOKEN']}"}
    async with httpx.AsyncClient(headers=headers, timeout=60) as http:
        async with streamable_http_client(url, http_client=http) as (read, write, *_):
            async with ClientSession(read, write) as s:
                await s.initialize()
                tools = await s.list_tools()
                print("tools:", sorted(t.name for t in tools.tools))
                for name, args in [("list_hosts", {}),
                                   ("ls", {"host": host, "path": os.path.dirname(path)}),
                                   ("tail", {"host": host, "path": path, "lines": 3}),
                                   ("cat", {"host": host, "path": path, "max_bytes": 40}),
                                   ("cat", {"host": host, "path": "/etc/shadow"})]:
                    r = await s.call_tool(name, args)
                    body = r.structured_content if r.structured_content is not None else \
                        [c.text for c in r.content]
                    print(f"--- {name} {args} error={r.is_error}\n{json.dumps(body, indent=1)[:600]}")


if __name__ == "__main__":
    asyncio.run(main(*sys.argv[1:4]))
