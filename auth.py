"""
MCP Authentication Middleware — OAuth 2.0 + PKCE + Supabase API Key Validation

Full-featured auth layer extracted from production. Handles:
- OAuth 2.0 well-known endpoint discovery
- Authorization endpoint with auto-authorize for known emails
- Token endpoint (authorization_code, refresh_token, client_credentials)
- JWT access/refresh token generation and validation
- API key validation with Supabase caching and fallback modes
- Organization whitelabeling (brand name, favicon from Host header)
- Usage tracking and token persistence
- Static file serving for branding assets
- Health check and admin usage endpoints

Template users should NOT modify this file. Configure via environment
variables and .env — see .env.example for all options.
"""

import os
import json
import asyncio
import time
import secrets
import base64
import hashlib
import logging
from collections import defaultdict
from urllib.parse import parse_qs, unquote, urlencode
from supabase import create_client, Client
import jwt

from tracking import current_api_key, token_counts, get_token_stats, set_last_api_key

logger = logging.getLogger("mcp-server")

# Usage tracking: {api_key: request_count} (in-memory cache, persisted to Supabase)
usage_counts = defaultdict(int)
_usage_write_queue: list[str] = []  # Queue of api_keys to update in Supabase

# JWT settings
JWT_SECRET = os.environ.get("JWT_SECRET", secrets.token_hex(32))
JWT_ALGORITHM = "HS256"
JWT_EXPIRY = int(os.environ.get("JWT_EXPIRY", 1800))  # Default 30 minutes

# Authorization code storage (in-memory, expires after 10 minutes)
_auth_codes: dict[str, dict] = {}  # {code: {client_id, code_challenge, redirect_uri, expires, api_key}}

# API key cache with TTL
# valid_keys: dict mapping key -> list of allowed_projects (empty list = all projects)
_key_cache = {
    "valid_keys": {},
    "blocked_keys": set(),
    "last_fetch": 0,
}
_CACHE_TTL = 300  # 5 minutes

# Organization cache: {cname_domain: {id, slug, brand_name, favicon_url}}
_org_cache = {
    "orgs": {},  # domain -> org dict
    "last_fetch": 0,
}

# Table names (supports dev/prod separation via ENV variable)
_env = os.environ.get("ENV", "prod").lower()
TABLE_API_KEYS = "api_keys_dev" if _env == "dev" else "api_keys"
TABLE_USAGE = "usage_dev" if _env == "dev" else "usage"

# Project ID for multi-MCP auth (required)
PROJECT_ID = os.environ.get("PROJECT_ID")
if not PROJECT_ID:
    raise ValueError("PROJECT_ID environment variable is required")

# Supabase client
_supabase: Client | None = None


def get_supabase() -> Client | None:
    """Get or initialize Supabase client."""
    global _supabase
    if _supabase is None:
        url = os.environ.get("SUPABASE_URL")
        key = os.environ.get("SUPABASE_KEY")
        if url and key:
            _supabase = create_client(url, key)
    return _supabase


def _refresh_key_cache_sync() -> bool:
    """Refresh the API key cache from Supabase (sync). Returns True on success."""
    supabase = get_supabase()
    if not supabase:
        return False

    try:
        # Select with organization_id if column exists, fall back without
        try:
            response = supabase.table(TABLE_API_KEYS).select("key, blocked, allowed_projects, organization_id").execute()
        except Exception:
            response = supabase.table(TABLE_API_KEYS).select("key, blocked, allowed_projects").execute()
        valid_keys = {}
        blocked_keys = set()

        for row in response.data:
            if row.get("blocked"):
                blocked_keys.add(row["key"])
            else:
                # Store allowed_projects and organization_id per key
                valid_keys[row["key"]] = {
                    "allowed_projects": row.get("allowed_projects") or [],
                    "organization_id": row.get("organization_id"),
                }

        _key_cache["valid_keys"] = valid_keys
        _key_cache["blocked_keys"] = blocked_keys
        _key_cache["last_fetch"] = time.time()
        return True
    except Exception:
        return False


async def _refresh_key_cache() -> bool:
    """Refresh the API key cache from Supabase (async-safe)."""
    return await asyncio.to_thread(_refresh_key_cache_sync)


def _refresh_org_cache_sync() -> bool:
    """Refresh the organization cache from Supabase (sync). Returns True on success."""
    supabase = get_supabase()
    if not supabase:
        return False

    try:
        response = supabase.table("organizations").select(
            "id, slug, brand_name, favicon_url, cname_domain"
        ).execute()
        orgs = {}
        for row in response.data:
            domain = row.get("cname_domain", "").lower()
            if domain:
                orgs[domain] = {
                    "id": row["id"],
                    "slug": row.get("slug"),
                    "brand_name": row.get("brand_name", "Your MCP"),
                    "favicon_url": row.get("favicon_url"),
                }
        _org_cache["orgs"] = orgs
        _org_cache["last_fetch"] = time.time()
        return True
    except Exception:
        return False


async def _refresh_org_cache() -> bool:
    """Refresh the organization cache (async-safe)."""
    return await asyncio.to_thread(_refresh_org_cache_sync)


async def get_org_for_host(host: str) -> dict | None:
    """Resolve a Host header to an organization. Returns org dict or None."""
    # Strip port if present
    domain = host.split(":")[0].lower() if host else ""

    now = time.time()
    if now - _org_cache["last_fetch"] >= _CACHE_TTL or _org_cache["last_fetch"] == 0:
        await _refresh_org_cache()

    return _org_cache["orgs"].get(domain)


def _lookup_api_key_by_email_sync(email: str) -> str | None:
    """Look up a valid API key by email. Returns key string or None."""
    supabase = get_supabase()
    if not supabase:
        return None

    try:
        response = supabase.table(TABLE_API_KEYS).select("key, blocked, allowed_projects").eq("email", email).execute()
        if not response.data:
            return None

        row = response.data[0]
        if row.get("blocked"):
            return None

        # Check project access
        allowed_projects = row.get("allowed_projects") or []
        if PROJECT_ID and allowed_projects and PROJECT_ID not in allowed_projects:
            return None

        return row["key"]
    except Exception:
        return None


async def _lookup_api_key_by_email(email: str) -> str | None:
    """Look up API key by email (async-safe)."""
    return await asyncio.to_thread(_lookup_api_key_by_email_sync, email)


def _validate_client_credentials_sync(client_id: str, client_secret: str) -> bool:
    """Validate OAuth client credentials against Supabase."""
    supabase = get_supabase()
    if not supabase:
        return False

    try:
        # client_id = email, client_secret = api key
        response = supabase.table(TABLE_API_KEYS).select("key, blocked, allowed_projects").eq("email", client_id).execute()
        if not response.data:
            return False

        row = response.data[0]
        if row.get("blocked"):
            return False

        if row.get("key") != client_secret:
            return False

        # Check project access (empty list = all projects allowed)
        allowed_projects = row.get("allowed_projects") or []
        if PROJECT_ID and allowed_projects and PROJECT_ID not in allowed_projects:
            return False

        return True
    except Exception:
        return False


async def _validate_client_credentials(client_id: str, client_secret: str) -> bool:
    """Validate OAuth client credentials (async-safe)."""
    return await asyncio.to_thread(_validate_client_credentials_sync, client_id, client_secret)


def generate_access_token(client_id: str, api_key: str) -> str:
    """Generate a JWT access token."""
    payload = {
        "sub": client_id,
        "api_key": api_key,
        "iat": int(time.time()),
        "exp": int(time.time()) + JWT_EXPIRY,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def validate_access_token(token: str) -> dict | None:
    """Validate a JWT access token. Returns payload if valid, None otherwise."""
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None


def _increment_usage_sync(api_key: str, organization_id: str | None = None) -> bool:
    """Increment usage count in Supabase (sync). Returns True on success."""
    supabase = get_supabase()
    if not supabase:
        return False

    try:
        row = {
            "api_key": api_key,
            "request_count": usage_counts[api_key],
            "last_used": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        if organization_id:
            row["organization_id"] = organization_id
        supabase.table(TABLE_USAGE).upsert(row, on_conflict="api_key").execute()
        return True
    except Exception:
        return False


async def increment_usage(api_key: str, organization_id: str | None = None):
    """Increment usage count (async-safe, persists to Supabase)."""
    usage_counts[api_key] += 1
    # Persist to Supabase in background (don't block request)
    asyncio.create_task(asyncio.to_thread(_increment_usage_sync, api_key, organization_id))


def _get_usage_from_supabase_sync() -> dict:
    """Get all usage counts from Supabase (sync)."""
    supabase = get_supabase()
    if not supabase:
        return dict(usage_counts)

    try:
        response = supabase.table(TABLE_USAGE).select("api_key, request_count, last_used").execute()
        return {row["api_key"]: {"count": row["request_count"], "last_used": row["last_used"]}
                for row in response.data}
    except Exception:
        return dict(usage_counts)


async def get_usage_stats() -> dict:
    """Get usage stats from Supabase (async-safe)."""
    return await asyncio.to_thread(_get_usage_from_supabase_sync)


def _persist_tokens_sync(api_key: str, tokens: dict) -> bool:
    """Persist token counts to Supabase (sync). Returns True on success."""
    supabase = get_supabase()
    if not supabase:
        return False

    try:
        supabase.table(TABLE_USAGE).upsert({
            "api_key": api_key,
            "input_tokens": tokens.get("input", 0),
            "output_tokens": tokens.get("output", 0),
            "last_used": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        }, on_conflict="api_key").execute()
        return True
    except Exception:
        return False


async def _persist_tokens_async(api_key: str, tokens: dict):
    """Persist token counts (async-safe, for callback)."""
    await asyncio.to_thread(_persist_tokens_sync, api_key, tokens)


def generate_auth_code(client_id: str, code_challenge: str, redirect_uri: str, api_key: str) -> str:
    """Generate an authorization code for PKCE flow."""
    code = secrets.token_urlsafe(32)
    _auth_codes[code] = {
        "client_id": client_id,
        "code_challenge": code_challenge,
        "redirect_uri": redirect_uri,
        "api_key": api_key,
        "expires": time.time() + 600,  # 10 minutes
    }
    return code


def validate_auth_code(code: str, client_id: str, code_verifier: str, redirect_uri: str) -> str | None:
    """Validate authorization code and PKCE. Returns api_key if valid."""
    if code not in _auth_codes:
        return None

    data = _auth_codes[code]

    # Check expiry
    if time.time() > data["expires"]:
        del _auth_codes[code]
        return None

    # Check client_id and redirect_uri match
    if data["client_id"] != client_id or data["redirect_uri"] != redirect_uri:
        return None

    # Validate PKCE code_verifier against code_challenge (S256)
    expected_challenge = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode()).digest()
    ).rstrip(b"=").decode()

    if expected_challenge != data["code_challenge"]:
        return None

    # Code is valid, remove it (single use)
    api_key = data["api_key"]
    del _auth_codes[code]
    return api_key


def _get_env_keys() -> tuple[dict, set]:
    """Load API keys from environment variables (fallback)."""
    valid_keys_str = os.environ.get("API_KEYS", "")
    blocked_keys_str = os.environ.get("BLOCKED_KEYS", "")

    valid_keys = {
        k.strip(): {"allowed_projects": [], "organization_id": None}
        for k in valid_keys_str.split(",") if k.strip()
    }
    blocked_keys = set(k.strip() for k in blocked_keys_str.split(",") if k.strip())

    return valid_keys, blocked_keys


async def _get_cached_keys() -> tuple[dict, set] | None:
    """Get valid and blocked keys from cache, refreshing if needed.

    Returns (valid_keys, blocked_keys) or None if unavailable and fallback=deny.
    valid_keys: dict mapping key -> {allowed_projects, organization_id}

    Fallback behavior configured via SUPABASE_FALLBACK env var:
    - "deny" (default): Return None, reject all requests
    - "allow": Return empty dicts/sets, allow all requests
    - "env": Fall back to API_KEYS/BLOCKED_KEYS env vars
    """
    now = time.time()
    cache_age = now - _key_cache["last_fetch"]

    # Refresh if cache is stale
    if cache_age >= _CACHE_TTL or _key_cache["last_fetch"] == 0:
        success = await _refresh_key_cache()
        if not success:
            # Refresh failed - check fallback behavior
            if _key_cache["last_fetch"] == 0:
                fallback = os.environ.get("SUPABASE_FALLBACK", "deny").lower()
                if fallback == "allow":
                    return {}, set()
                elif fallback == "env":
                    return _get_env_keys()
                else:  # "deny" or unknown
                    return None
            # If refresh fails but we have stale data, use it

    return _key_cache["valid_keys"], _key_cache["blocked_keys"]


# API Key Authentication Middleware
async def get_api_keys() -> tuple[set, set] | None:
    """Load API keys from Supabase with caching.

    Returns (valid_keys, blocked_keys) or None if unavailable.
    """
    return await _get_cached_keys()


class APIKeyAuthMiddleware:
    """ASGI middleware for API key auth + OAuth probe handling.

    Wraps the fastmcp HTTP app with:
    - OAuth 2.0 well-known endpoint handling
    - Authorization + token endpoints (PKCE flow)
    - API key / JWT Bearer auth on MCP endpoints
    - Health check and usage endpoints
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        method = scope.get("method", "GET")

        # =====================================================================
        # OAuth probe handlers - return 200 to avoid 404 error flash
        # =====================================================================

        # Get base URL for OAuth metadata
        host = None
        for header_name, header_value in scope.get("headers", []):
            if header_name == b"host":
                host = header_value.decode()
                break
        scheme = "https" if scope.get("scheme") == "https" or host else "https"
        base_url = f"{scheme}://{host}" if host else "https://localhost"

        # Resolve white-label org from Host header
        org = await get_org_for_host(host) if host else None
        brand_name = org["brand_name"] if org else "Your MCP"
        favicon_url = org["favicon_url"] if org else None
        org_id = org["id"] if org else None

        if path.startswith("/.well-known/oauth-protected-resource"):
            metadata = {
                "resource": base_url,
                "authorization_servers": [base_url],
            }
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [[b"content-type", b"application/json"]],
            })
            await send({
                "type": "http.response.body",
                "body": json.dumps(metadata).encode(),
            })
            return

        if path == "/.well-known/oauth-authorization-server":
            metadata = {
                "issuer": base_url,
                "authorization_endpoint": f"{base_url}/authorize",
                "token_endpoint": f"{base_url}/token",
                "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic", "none"],
                "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
                "response_types_supported": ["code", "token"],
                "code_challenge_methods_supported": ["S256"],
                "scopes_supported": ["mcp", "claudeai"],
            }
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [[b"content-type", b"application/json"]],
            })
            await send({
                "type": "http.response.body",
                "body": json.dumps(metadata).encode(),
            })
            return

        if path == "/register":
            # OAuth dynamic client registration - not supported
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [[b"content-type", b"application/json"]],
            })
            await send({
                "type": "http.response.body",
                "body": b'{"registration_enabled": false}',
            })
            return

        # OAuth authorize endpoint
        if path == "/authorize":
            query_string = scope.get("query_string", b"").decode()
            params = dict(p.split("=", 1) for p in query_string.split("&") if "=" in p)

            # URL decode params
            response_type = unquote(params.get("response_type", ""))
            client_id = unquote(params.get("client_id", ""))
            redirect_uri = unquote(params.get("redirect_uri", ""))
            code_challenge = unquote(params.get("code_challenge", ""))
            code_challenge_method = unquote(params.get("code_challenge_method", ""))
            state = unquote(params.get("state", ""))
            scope_param = unquote(params.get("scope", ""))

            if method == "GET":
                # Auto-authorize: if client_id is a known email, skip the form
                if client_id and "@" in client_id:
                    api_key = await _lookup_api_key_by_email(client_id)
                    if api_key:
                        logger.info(f"OAuth auto-authorize: {client_id}")
                        auth_code = generate_auth_code(client_id, code_challenge, redirect_uri, api_key)
                        redirect_params = {"code": auth_code}
                        if state:
                            redirect_params["state"] = state
                        redirect_url = f"{redirect_uri}?{urlencode(redirect_params)}"
                        await send({
                            "type": "http.response.start",
                            "status": 302,
                            "headers": [
                                [b"location", redirect_url.encode()],
                                [b"content-type", b"text/html"],
                            ],
                        })
                        await send({"type": "http.response.body", "body": b"Redirecting..."})
                        return

                # Fallback: show login form if auto-authorize didn't match
                favicon_tag = f'<link rel="icon" href="{favicon_url}">' if favicon_url else ""
                html = f'''<!DOCTYPE html>
<html>
<head>
    <title>Authorize - {brand_name}</title>
    {favicon_tag}
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
               display: flex; justify-content: center; align-items: center; min-height: 100vh;
               margin: 0; background: #f5f5f5; }}
        .container {{ background: white; padding: 2rem; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                     max-width: 400px; width: 90%; }}
        h1 {{ margin: 0 0 1rem; font-size: 1.5rem; }}
        p {{ color: #666; margin-bottom: 1.5rem; }}
        label {{ display: block; margin-bottom: 0.5rem; font-weight: 500; }}
        input {{ width: 100%; padding: 0.75rem; margin-bottom: 1rem; border: 1px solid #ddd;
                border-radius: 4px; box-sizing: border-box; font-size: 1rem; }}
        button {{ width: 100%; padding: 0.75rem; background: #007bff; color: white; border: none;
                 border-radius: 4px; font-size: 1rem; cursor: pointer; }}
        button:hover {{ background: #0056b3; }}
        .error {{ color: #dc3545; margin-bottom: 1rem; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Authorize Access</h1>
        <p>Sign in to connect <strong>{brand_name}</strong> to Claude.</p>
        <form method="POST">
            <input type="hidden" name="response_type" value="{response_type}">
            <input type="hidden" name="client_id" value="{client_id}">
            <input type="hidden" name="redirect_uri" value="{redirect_uri}">
            <input type="hidden" name="code_challenge" value="{code_challenge}">
            <input type="hidden" name="code_challenge_method" value="{code_challenge_method}">
            <input type="hidden" name="state" value="{state}">
            <input type="hidden" name="scope" value="{scope_param}">
            <label for="email">Email</label>
            <input type="email" id="email" name="email" required placeholder="you@example.com" value="{client_id}">
            <label for="api_key">API Key</label>
            <input type="password" id="api_key" name="api_key" required placeholder="sk_...">
            <button type="submit">Authorize</button>
        </form>
    </div>
<script>if(document.getElementById('email').value)document.getElementById('api_key').focus()</script>
</body>
</html>'''
                await send({
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [[b"content-type", b"text/html"]],
                })
                await send({
                    "type": "http.response.body",
                    "body": html.encode(),
                })
                return

            elif method == "POST":
                # Process login form
                body = b""
                while True:
                    message = await receive()
                    body += message.get("body", b"")
                    if not message.get("more_body", False):
                        break

                form_data = parse_qs(body.decode())
                email = form_data.get("email", [""])[0]
                api_key = form_data.get("api_key", [""])[0]
                response_type = form_data.get("response_type", [""])[0]
                client_id = form_data.get("client_id", [""])[0]
                redirect_uri = form_data.get("redirect_uri", [""])[0]
                code_challenge = form_data.get("code_challenge", [""])[0]
                state = form_data.get("state", [""])[0]

                # Validate credentials
                is_valid = await _validate_client_credentials(email, api_key)

                if not is_valid:
                    # Show error
                    html = f'''<!DOCTYPE html>
<html>
<head>
    <title>Authorization Failed</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
               display: flex; justify-content: center; align-items: center; min-height: 100vh;
               margin: 0; background: #f5f5f5; }}
        .container {{ background: white; padding: 2rem; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                     max-width: 400px; width: 90%; text-align: center; }}
        .error {{ color: #dc3545; }}
        a {{ color: #007bff; }}
    </style>
</head>
<body>
    <div class="container">
        <h1 class="error">Authorization Failed</h1>
        <p>Invalid email or API key. Please try again.</p>
        <a href="javascript:history.back()">Go Back</a>
    </div>
</body>
</html>'''
                    await send({
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [[b"content-type", b"text/html"]],
                    })
                    await send({
                        "type": "http.response.body",
                        "body": html.encode(),
                    })
                    return

                # Generate authorization code
                auth_code = generate_auth_code(client_id, code_challenge, redirect_uri, api_key)

                # Build redirect URL
                redirect_params = {"code": auth_code}
                if state:
                    redirect_params["state"] = state
                redirect_url = f"{redirect_uri}?{urlencode(redirect_params)}"

                # Auto-redirect back to Claude
                await send({
                    "type": "http.response.start",
                    "status": 302,
                    "headers": [
                        [b"location", redirect_url.encode()],
                        [b"content-type", b"text/html"],
                    ],
                })
                await send({
                    "type": "http.response.body",
                    "body": b"Redirecting...",
                })
                return

        # OAuth token endpoint
        if path == "/token" and method == "POST":
            # Read request body
            body = b""
            while True:
                message = await receive()
                body += message.get("body", b"")
                if not message.get("more_body", False):
                    break

            # Parse form body
            try:
                params = parse_qs(body.decode())
            except Exception:
                params = {}

            grant_type = params.get("grant_type", ["client_credentials"])[0]
            client_id = params.get("client_id", [None])[0]
            client_secret = params.get("client_secret", [None])[0]

            # Try client_secret_basic (Authorization header) if not in body
            if not client_secret:
                headers = dict(scope.get("headers", []))
                auth_header = headers.get(b"authorization", b"").decode()
                if auth_header.startswith("Basic "):
                    try:
                        decoded = base64.b64decode(auth_header[6:]).decode()
                        basic_client_id, client_secret = decoded.split(":", 1)
                        if not client_id:
                            client_id = basic_client_id
                    except Exception:
                        pass

            if grant_type == "authorization_code":
                # PKCE Authorization Code flow
                code = params.get("code", [None])[0]
                code_verifier = params.get("code_verifier", [None])[0]
                redirect_uri = params.get("redirect_uri", [None])[0]

                if not code or not code_verifier or not redirect_uri:
                    await send({
                        "type": "http.response.start",
                        "status": 400,
                        "headers": [[b"content-type", b"application/json"]],
                    })
                    await send({
                        "type": "http.response.body",
                        "body": b'{"error": "invalid_request", "error_description": "Missing code, code_verifier, or redirect_uri"}',
                    })
                    return

                # Validate authorization code and PKCE
                api_key = validate_auth_code(code, client_id or "", code_verifier, redirect_uri)
                if not api_key:
                    await send({
                        "type": "http.response.start",
                        "status": 400,
                        "headers": [[b"content-type", b"application/json"]],
                    })
                    await send({
                        "type": "http.response.body",
                        "body": b'{"error": "invalid_grant", "error_description": "Invalid or expired authorization code"}',
                    })
                    return

                # Generate token
                access_token = generate_access_token(client_id or "oauth_user", api_key)

            elif grant_type == "refresh_token":
                # Refresh token flow — validate the refresh JWT and issue new tokens
                refresh_token_str = params.get("refresh_token", [None])[0]
                if not refresh_token_str:
                    await send({
                        "type": "http.response.start",
                        "status": 400,
                        "headers": [[b"content-type", b"application/json"]],
                    })
                    await send({
                        "type": "http.response.body",
                        "body": b'{"error": "invalid_request", "error_description": "Missing refresh_token"}',
                    })
                    return

                refresh_payload = validate_access_token(refresh_token_str)
                if not refresh_payload or refresh_payload.get("type") != "refresh":
                    await send({
                        "type": "http.response.start",
                        "status": 400,
                        "headers": [[b"content-type", b"application/json"]],
                    })
                    await send({
                        "type": "http.response.body",
                        "body": b'{"error": "invalid_grant", "error_description": "Refresh token is invalid or expired"}',
                    })
                    return

                # Issue new access token from refresh token claims
                api_key = refresh_payload.get("api_key", "")
                client_id = refresh_payload.get("sub", "oauth_user")
                access_token = generate_access_token(client_id, api_key)

            elif grant_type == "client_credentials":
                # Client credentials flow
                if not client_id or not client_secret:
                    await send({
                        "type": "http.response.start",
                        "status": 400,
                        "headers": [[b"content-type", b"application/json"]],
                    })
                    await send({
                        "type": "http.response.body",
                        "body": b'{"error": "invalid_request", "error_description": "Missing client credentials"}',
                    })
                    return

                is_valid = await _validate_client_credentials(client_id, client_secret)
                if not is_valid:
                    await send({
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [[b"content-type", b"application/json"]],
                    })
                    await send({
                        "type": "http.response.body",
                        "body": b'{"error": "invalid_client", "error_description": "Invalid client credentials"}',
                    })
                    return

                access_token = generate_access_token(client_id, client_secret)

            else:
                await send({
                    "type": "http.response.start",
                    "status": 400,
                    "headers": [[b"content-type", b"application/json"]],
                })
                await send({
                    "type": "http.response.body",
                    "body": b'{"error": "unsupported_grant_type"}',
                })
                return

            # Determine the API key for token generation
            token_api_key = client_secret if grant_type == "client_credentials" else api_key
            token_client_id = client_id or "oauth_user"

            # Generate refresh token (longer expiry)
            refresh_token = jwt.encode({
                "sub": token_client_id,
                "api_key": token_api_key,
                "type": "refresh",
                "iat": int(time.time()),
                "exp": int(time.time()) + 86400 * 7,  # 7 days
            }, JWT_SECRET, algorithm=JWT_ALGORITHM)

            # Get requested scope from params, default to mcp
            requested_scope = params.get("scope", ["mcp"])[0] if params.get("scope") else "mcp"

            token_response = {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": JWT_EXPIRY,
                "refresh_token": refresh_token,
                "scope": requested_scope,
            }

            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    [b"content-type", b"application/json"],
                    [b"cache-control", b"no-store"],
                ],
            })
            await send({
                "type": "http.response.body",
                "body": json.dumps(token_response).encode(),
            })
            return

        # Static file serving (favicons, logos)
        if path.startswith("/static/"):
            filename = path.split("/")[-1]
            # Sanitize: only allow alphanumeric, dash, dot, underscore
            if not all(c.isalnum() or c in "-_." for c in filename) or ".." in filename:
                await send({"type": "http.response.start", "status": 400, "headers": []})
                await send({"type": "http.response.body", "body": b""})
                return
            static_dir = os.path.join(os.path.dirname(__file__), "static")
            filepath = os.path.join(static_dir, filename)
            if os.path.isfile(filepath):
                content_type = b"image/svg+xml" if filename.endswith(".svg") else b"image/png" if filename.endswith(".png") else b"application/octet-stream"
                with open(filepath, "rb") as f:
                    data = f.read()
                await send({
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [
                        [b"content-type", content_type],
                        [b"cache-control", b"public, max-age=86400"],
                    ],
                })
                await send({"type": "http.response.body", "body": data})
            else:
                await send({"type": "http.response.start", "status": 404, "headers": []})
                await send({"type": "http.response.body", "body": b""})
            return

        # Health check endpoint
        if path == "/health":
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [[b"content-type", b"application/json"]],
            })
            await send({
                "type": "http.response.body",
                "body": b'{"status": "ok"}',
            })
            return

        # Usage endpoint - requires admin_key query param
        if path == "/usage":
            query_string = scope.get("query_string", b"").decode()
            params = dict(p.split("=") for p in query_string.split("&") if "=" in p)
            admin_key = params.get("admin_key", "")

            keys = await get_api_keys()
            if keys is None:
                await send({
                    "type": "http.response.start",
                    "status": 503,
                    "headers": [[b"content-type", b"application/json"]],
                })
                await send({
                    "type": "http.response.body",
                    "body": b'{"error": "Service unavailable"}',
                })
                return

            valid_keys, _ = keys
            if admin_key and admin_key in valid_keys:
                usage_stats = await get_usage_stats()
                token_stats = get_token_stats()
                # Merge token stats into usage stats
                combined = {}
                for api_key in set(usage_stats.keys()) | set(token_stats.keys()):
                    combined[api_key] = {
                        "requests": usage_stats.get(api_key, {}).get("count", 0),
                        "last_used": usage_stats.get(api_key, {}).get("last_used"),
                        "input_tokens": token_stats.get(api_key, {}).get("input", 0),
                        "output_tokens": token_stats.get(api_key, {}).get("output", 0),
                    }
                body = json.dumps(combined).encode()
                await send({
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [[b"content-type", b"application/json"]],
                })
                await send({
                    "type": "http.response.body",
                    "body": body,
                })
            else:
                await send({
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [[b"content-type", b"application/json"]],
                })
                await send({
                    "type": "http.response.body",
                    "body": b'{"error": "Invalid or missing admin_key"}',
                })
            return

        # MCP endpoints: authenticate before passing to fastmcp
        # fastmcp uses /mcp as the default endpoint for streamable HTTP
        # Also handle "/" so clients don't need to know the /mcp path
        if path.startswith("/mcp") or path == "/":
            # Rewrite "/" to "/mcp" so fastmcp receives the correct path
            if path == "/":
                scope = dict(scope, path="/mcp", raw_path=b"/mcp")

            # Log MCP requests with JSON-RPC method detection
            if method == "POST":
                body_parts = []
                async def receive_wrapper():
                    message = await receive()
                    body_parts.append(message.get("body", b""))
                    return message

                # Peek at body to log the JSON-RPC method
                first_message = await receive()
                body_parts.append(first_message.get("body", b""))
                body_so_far = b"".join(body_parts)
                try:
                    rpc = json.loads(body_so_far)
                    rpc_method = rpc.get("method", "?")
                    rpc_id = rpc.get("id", "?")
                    # Log tool calls with params
                    if rpc_method == "tools/call":
                        tool_name = rpc.get("params", {}).get("name", "?")
                        logger.info(f"MCP {rpc_method} id={rpc_id} tool={tool_name}")
                    else:
                        logger.info(f"MCP {rpc_method} id={rpc_id}")
                except (json.JSONDecodeError, TypeError):
                    logger.info(f"MCP POST (non-JSON body, {len(body_so_far)} bytes)")

                # Replay the consumed body for fastmcp
                replayed = False
                original_receive = receive
                async def replay_receive():
                    nonlocal replayed
                    if not replayed:
                        replayed = True
                        return first_message
                    return await original_receive()
                receive = replay_receive
            elif method == "DELETE":
                logger.info("MCP session closed (DELETE)")
            else:
                logger.info(f"MCP {method} {path}")

            # Extract API key from query parameter or headers
            query_string = scope.get("query_string", b"").decode()
            params = dict(p.split("=") for p in query_string.split("&") if "=" in p)
            api_key = params.get("api_key", "")

            # Check headers if not in query param
            jwt_authenticated = False
            if not api_key:
                headers = dict(scope.get("headers", []))
                auth_header = headers.get(b"authorization", b"").decode()
                if auth_header.startswith("Bearer "):
                    token = auth_header[7:]
                    # Try to validate as JWT first
                    jwt_payload = validate_access_token(token)
                    if jwt_payload:
                        api_key = jwt_payload.get("api_key", "")
                        jwt_authenticated = True  # JWT is valid, trust it
                    else:
                        # Not a valid JWT, treat as raw API key
                        api_key = token
                else:
                    api_key = headers.get(b"x-api-key", b"").decode()

            keys = await get_api_keys()

            # If Supabase unavailable and fallback=deny, reject
            if keys is None:
                await send({
                    "type": "http.response.start",
                    "status": 503,
                    "headers": [[b"content-type", b"application/json"]],
                })
                await send({
                    "type": "http.response.body",
                    "body": b'{"error": "Service unavailable"}',
                })
                return

            valid_keys, blocked_keys = keys

            # If no keys configured (fallback=allow or empty table), allow all
            if not valid_keys and not blocked_keys:
                await self.app(scope, receive, send)
                return

            # If JWT is valid, verify the underlying key is still valid
            if jwt_authenticated and api_key:
                # Check if key has been blocked since JWT was issued
                if api_key in blocked_keys:
                    logger.info(f"MCP auth: JWT key blocked, key=...{api_key[-6:]}")
                    await send({
                        "type": "http.response.start",
                        "status": 403,
                        "headers": [[b"content-type", b"application/json"]],
                    })
                    await send({
                        "type": "http.response.body",
                        "body": b'{"error": "API key is blocked"}',
                    })
                    return

                # Check allowed_projects if key is in cache
                if api_key in valid_keys:
                    key_info = valid_keys[api_key]
                    allowed_projects = key_info["allowed_projects"]
                    if PROJECT_ID and allowed_projects and PROJECT_ID not in allowed_projects:
                        logger.info(f"MCP auth: JWT key not authorized for project, key=...{api_key[-6:]}")
                        await send({
                            "type": "http.response.start",
                            "status": 403,
                            "headers": [[b"content-type", b"application/json"]],
                        })
                        await send({
                            "type": "http.response.body",
                            "body": b'{"error": "API key not authorized for this project"}',
                        })
                        return

                    # Check org scoping
                    key_org_id = key_info.get("organization_id")
                    if org_id and key_org_id and org_id != key_org_id:
                        await send({
                            "type": "http.response.start",
                            "status": 403,
                            "headers": [[b"content-type", b"application/json"]],
                        })
                        await send({
                            "type": "http.response.body",
                            "body": b'{"error": "API key does not belong to this organization"}',
                        })
                        return

                logger.info(f"MCP auth: JWT validated, key=...{api_key[-6:]}")
                await increment_usage(api_key, org_id)
                current_api_key.set(api_key)  # Set for token tracking
                set_last_api_key(api_key)  # Fallback for FastMCP context
                await self.app(scope, receive, send)
                return

            # Check if key is blocked
            if api_key in blocked_keys:
                await send({
                    "type": "http.response.start",
                    "status": 403,
                    "headers": [[b"content-type", b"application/json"]],
                })
                await send({
                    "type": "http.response.body",
                    "body": b'{"error": "API key is blocked"}',
                })
                return

            # Check if key is valid
            if api_key in valid_keys:
                key_info = valid_keys[api_key]
                logger.info(f"MCP auth: API key validated, key=...{api_key[-6:]}")

                # Check project access (empty list = all projects allowed)
                allowed_projects = key_info["allowed_projects"]
                if PROJECT_ID and allowed_projects and PROJECT_ID not in allowed_projects:
                    await send({
                        "type": "http.response.start",
                        "status": 403,
                        "headers": [[b"content-type", b"application/json"]],
                    })
                    await send({
                        "type": "http.response.body",
                        "body": b'{"error": "API key not authorized for this project"}',
                    })
                    return

                # Scope key to org if both org_id (from Host) and key's org match
                key_org_id = key_info.get("organization_id")
                if org_id and key_org_id and org_id != key_org_id:
                    await send({
                        "type": "http.response.start",
                        "status": 403,
                        "headers": [[b"content-type", b"application/json"]],
                    })
                    await send({
                        "type": "http.response.body",
                        "body": b'{"error": "API key does not belong to this organization"}',
                    })
                    return

                await increment_usage(api_key, org_id or key_org_id)
                current_api_key.set(api_key)  # Set for token tracking
                set_last_api_key(api_key)  # Fallback for FastMCP context
                await self.app(scope, receive, send)
                return

            # Reject - invalid or missing key (include WWW-Authenticate per MCP spec)
            resource_metadata_url = f"{base_url}/.well-known/oauth-protected-resource"
            www_auth = f'Bearer resource_metadata="{resource_metadata_url}"'
            await send({
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    [b"content-type", b"application/json"],
                    [b"www-authenticate", www_auth.encode()],
                ],
            })
            await send({
                "type": "http.response.body",
                "body": b'{"error": "Invalid or missing API key"}',
            })
            return

        # All other paths: pass through to fastmcp
        await self.app(scope, receive, send)


def create_authenticated_app(app):
    """Wrap the HTTP app with API key authentication."""
    return APIKeyAuthMiddleware(app)
