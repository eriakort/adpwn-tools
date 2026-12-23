"""
Minimal MCP client sketch to exercise one adpwn tool against a lab DC.

Requires:
  pip install mcp
  A running server.py (stdio) or change to streamable-http.

Usage (stdio example):
  python test_client.py
"""

import asyncio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

async def main():
    # Point at the server.py we just added
    server_params = StdioServerParameters(
        command="python",
        args=["server.py"],
    )

    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            # List tools to confirm registration
            tools = await session.list_tools()
            print("Available tools:", [t.name for t in tools.tools])

            # Example call – replace with real lab values
            # This is a dry-run style read (bloodyad_writable) so it is safe to try
            result = await session.call_tool(
                "bloodyad_writable",
                arguments={
                    "host": "10.10.11.100",
                    "domain": "corp.local",
                    "username": "svc-alfresco",
                    "password": "s3rvice",
                    "detail": True,
                },
            )
            print("Tool result:", result)

if __name__ == "__main__":
    asyncio.run(main())
