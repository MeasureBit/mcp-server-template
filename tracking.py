"""Token and usage tracking with context variables.

Uses contextvars to pass API key through async call stack without
modifying function signatures. Falls back to last-known key if
contextvar isn't propagated (e.g. FastMCP tool handlers).
"""

import contextvars
import asyncio
import logging
import time
from collections import defaultdict

logger = logging.getLogger("mcp-server")

# Context variable for current API key (set by auth middleware)
current_api_key: contextvars.ContextVar[str] = contextvars.ContextVar('current_api_key', default='')

# Fallback: last API key seen by the middleware (for when contextvars don't propagate)
_last_api_key: str = ''

# In-memory token counters: {api_key: {"input": N, "output": N}}
token_counts: dict[str, dict[str, int]] = defaultdict(lambda: {"input": 0, "output": 0})

# Callback for Supabase persistence (set by server.py to avoid circular import)
_persist_callback = None


def set_persist_callback(callback):
    """Set the callback function for persisting tokens to Supabase."""
    global _persist_callback
    _persist_callback = callback


def set_last_api_key(api_key: str):
    """Set the fallback API key (called by middleware)."""
    global _last_api_key
    _last_api_key = api_key


async def track_tokens(input_tokens: int, output_tokens: int):
    """Track token usage for current API key.

    Called after each LLM call. Updates in-memory counter and
    triggers background persistence if callback is set.
    """
    api_key = current_api_key.get()
    if not api_key:
        api_key = _last_api_key
    if not api_key:
        logger.warning(f"track_tokens: no API key available, dropping {input_tokens}in/{output_tokens}out")
        return

    token_counts[api_key]["input"] += input_tokens
    token_counts[api_key]["output"] += output_tokens
    logger.info(f"Tokens tracked: key=...{api_key[-6:]} +{input_tokens}in/+{output_tokens}out (total: {token_counts[api_key]['input']}in/{token_counts[api_key]['output']}out)")

    # Trigger background persistence if callback is set
    if _persist_callback:
        asyncio.create_task(_persist_callback(api_key, token_counts[api_key]))


def get_token_stats() -> dict:
    """Get all token counts (for /usage endpoint)."""
    return {k: dict(v) for k, v in token_counts.items()}
