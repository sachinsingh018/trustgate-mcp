"""Run the TrustGate MCP server over stdio."""

from __future__ import annotations

from core.gateway import TrustGate
from mcp_server.server import build_mcp_server


def main() -> int:
    gateway = TrustGate()
    try:
        build_mcp_server(gateway).run("stdio")
    finally:
        gateway.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
