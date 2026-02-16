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
# The instructions field tells LLMs how to use your server — workflow patterns,
# what to ask users, how to present results, and important constraints.
# This is the single most impactful way to guide LLM behavior.
mcp = FastMCP(
    "your_mcp_name",
    instructions="""Describe what your MCP server does in 1-2 sentences.

## Workflow
Explain the typical tool call sequence. For example:
1. tool_a — do this first
2. tool_b — then do this with the result

## Before calling any tool
List what the LLM should collect from the user before making calls.

## Presenting results
Explain how the LLM should format and present tool output to the user.

## Important
List constraints, gotchas, and rules the LLM must follow.
"""
)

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
