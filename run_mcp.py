"""Clean stdio entrypoint for Roshi's Eufy & Camera Evidence MCP."""

from __future__ import annotations

from eufy_mcp.server import main

if __name__ == "__main__":
    raise SystemExit(main())
