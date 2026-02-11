"""
MCP Server Template — Streamable HTTP with Full Auth Infrastructure

Production-ready MCP server with OAuth 2.0 + PKCE, Supabase API key
validation, organization whitelabeling, usage tracking, and refresh tokens.

Add your tools below in the "MCP Tools" section. Auth, tracking, and
infrastructure are handled by auth.py and tracking.py — no need to modify them.

TRANSPORT: Set TRANSPORT=http for streamable HTTP, or omit for stdio.
"""

import os
import logging
from fastmcp import FastMCP

from auth import create_authenticated_app, _persist_tokens_async
from tracking import set_persist_callback

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("mcp-server")

# Initialize FastMCP server
mcp = FastMCP("your_mcp_name")

# Register token persistence callback
set_persist_callback(_persist_tokens_async)


# =============================================================================
# MCP Tools — Add your tools here using @mcp.tool decorators
# =============================================================================

@mcp.tool(
    name="echo",
    annotations={
        "title": "Echo",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
)
async def echo(message: str) -> str:
    """Echo a message back. Replace this with your own tools.

    Args:
        message: The message to echo back.

    Returns:
        The same message, echoed back.
    """
    logger.info(f"Tool echo: message={message}")
    return message


# =============================================================================
# Entry point
# =============================================================================

if __name__ == "__main__":
    transport = os.environ.get("TRANSPORT", "stdio")

    if transport == "http":
        import uvicorn
        port = int(os.environ.get("PORT", 8000))

        # Get the ASGI app from fastmcp and wrap with auth middleware
        app = create_authenticated_app(mcp.http_app())

        uvicorn.run(app, host="0.0.0.0", port=port)
    else:
        mcp.run()
