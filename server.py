#!/usr/bin/env python3
"""Grok Announce — single-tool MCP server for Home Assistant announcements.

Exposes exactly ONE tool (`announce_message`) to Grok. When Grok calls it
with a message, the service:
  1. Sets input_text.alexa_announcement in Home Assistant to the message.
  2. Announces the message on all Alexa Echo devices
     (notify.everywhere_announce).

Authentication: built-in OAuth 2.1 authorization server (MCP Python SDK),
single user (bcrypt password), Dynamic Client Registration plus an optional
static client for Grok, rotating refresh tokens, SQLite persistence.

Configuration: /data/options.json (Home Assistant add-on) or environment
variables. No secrets are hardcoded.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import secrets
import time
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlparse

import aiosqlite
import bcrypt
import httpx
import uvicorn
from pydantic import AnyUrl, Field
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    construct_redirect_uri,
)
from mcp.server.auth.settings import (
    AuthSettings,
    ClientRegistrationOptions,
    RevocationOptions,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

log = logging.getLogger("grok_announce")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

ANNOUNCE_ENTITY = "input_text.alexa_announcement"
NOTIFY_ENTITY = "notify.everywhere_announce"
SCOPE = "announce"

ACCESS_TOKEN_TTL = 3600            # 1 hour
REFRESH_TOKEN_TTL = 30 * 86400     # 30 days
AUTH_CODE_TTL = 300                # 5 minutes
LOGIN_STATE_TTL = 1800             # 30 minutes
MAX_LOGIN_FAILURES = 5
LOGIN_LOCKOUT_SECONDS = 300        # 5 minutes

SCHEMA = """
CREATE TABLE IF NOT EXISTS clients (
    client_id TEXT PRIMARY KEY,
    client_secret TEXT,
    redirect_uris TEXT NOT NULL DEFAULT '[]',
    grant_types TEXT NOT NULL DEFAULT '["authorization_code", "refresh_token"]',
    response_types TEXT NOT NULL DEFAULT '["code"]',
    scope TEXT NOT NULL DEFAULT 'announce',
    token_endpoint_auth_method TEXT NOT NULL DEFAULT 'client_secret_post',
    issued_at INTEGER NOT NULL,
    secret_expires_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS auth_codes (
    code TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    redirect_uri_provided_explicitly INTEGER NOT NULL DEFAULT 1,
    expires_at REAL NOT NULL,
    scopes TEXT NOT NULL DEFAULT '["announce"]',
    code_challenge TEXT NOT NULL,
    resource TEXT,
    subject TEXT
);
CREATE TABLE IF NOT EXISTS access_tokens (
    token TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    scopes TEXT NOT NULL DEFAULT '["announce"]',
    expires_at INTEGER NOT NULL,
    resource TEXT,
    subject TEXT
);
CREATE TABLE IF NOT EXISTS refresh_tokens (
    token TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    scopes TEXT NOT NULL DEFAULT '["announce"]',
    expires_at INTEGER NOT NULL,
    subject TEXT
);
CREATE TABLE IF NOT EXISTS login_states (
    state TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    redirect_uri_provided_explicitly INTEGER NOT NULL DEFAULT 1,
    resource TEXT,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS login_attempts (
    ip TEXT PRIMARY KEY,
    failures INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0
);
"""


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def load_config() -> dict[str, Any]:
    """Load config from /data/options.json (add-on) overlaid with env vars."""
    cfg: dict[str, Any] = {
        "ha_url": "http://homeassistant.local.hass.io:8123",
        "ha_token": "",
        "oauth_username": "adrian",
        "oauth_password_hash": "",
        "grok_client_id": "grok",
        "grok_client_secret": "",
        "public_url": "https://YOUR-DOMAIN.duckdns.org/announce-mcp",
        "max_message_length": 200,
        "rate_limit_seconds": 10,
        "port": 8000,
        "db_path": "/data/auth.db",
    }
    options_path = Path("/data/options.json")
    if options_path.exists():
        cfg.update(json.loads(options_path.read_text()))
    for key in list(cfg):
        env_val = os.getenv(key.upper())
        if env_val is not None:
            cfg[key] = env_val
    cfg["max_message_length"] = int(cfg["max_message_length"])
    cfg["rate_limit_seconds"] = int(cfg["rate_limit_seconds"])
    cfg["port"] = int(cfg["port"])
    for required in ("ha_token", "oauth_password_hash", "grok_client_secret"):
        if not cfg[required]:
            raise SystemExit(f"Missing required configuration: {required}")
    cfg["public_url"] = str(cfg["public_url"]).rstrip("/")
    return cfg


# ---------------------------------------------------------------------------
# OAuth provider (single user, SQLite-backed)
# ---------------------------------------------------------------------------

class AnnounceOAuthProvider(
    OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]
):
    """OAuth 2.1 authorization server for one user.

    Based on the MCP Python SDK's `examples/servers/simple-auth` provider,
    with: SQLite persistence instead of in-memory dicts, bcrypt password
    instead of hardcoded demo credentials, refresh-token support with
    rotation (the example has none), and a static client for Grok in
    addition to Dynamic Client Registration.
    """

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.cfg = cfg
        self.db_path = str(cfg["db_path"])
        self.server_url = str(cfg["public_url"])
        self.username = str(cfg["oauth_username"])
        self.password_hash = str(cfg["oauth_password_hash"]).encode()
        self.static_client_id = str(cfg["grok_client_id"])
        self.static_client_secret = str(cfg["grok_client_secret"])

    async def init_db(self) -> None:
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        async with aiosqlite.connect(self.db_path) as db:
            await db.executescript(SCHEMA)
            # Seed the static client for Grok (used only if Grok's form
            # asks for a client ID/secret instead of using DCR).
            # Grok's redirect URI must be registered, otherwise the
            # authorize step fails with "Redirect URI ... not registered
            # for client". Upsert so an existing row (seeded earlier with
            # an empty redirect list) gets the URI added on rebuild.
            await db.execute(
                "INSERT INTO clients"
                " (client_id, client_secret, redirect_uris, issued_at)"
                " VALUES (?, ?, ?, ?)"
                " ON CONFLICT(client_id) DO UPDATE SET"
                " client_secret=excluded.client_secret,"
                " redirect_uris=excluded.redirect_uris",
                (self.static_client_id, self.static_client_secret,
                 json.dumps(["https://grok.com/connectors-oauth-exchange-code/"]),
                 int(time.time())),
            )
            await db.commit()

    # -- clients ----------------------------------------------------------

    @staticmethod
    def _row_to_client(row: aiosqlite.Row) -> OAuthClientInformationFull:
        return OAuthClientInformationFull(
            client_id=row["client_id"],
            client_secret=row["client_secret"],
            redirect_uris=[AnyUrl(u) for u in json.loads(row["redirect_uris"])],
            grant_types=json.loads(row["grant_types"]),
            response_types=json.loads(row["response_types"]),
            scope=row["scope"],
            token_endpoint_auth_method=row["token_endpoint_auth_method"],
            client_id_issued_at=row["issued_at"],
            client_secret_expires_at=row["secret_expires_at"],
        )

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                "SELECT * FROM clients WHERE client_id = ?", (client_id,)
            ) as cur:
                row = await cur.fetchone()
        if not row:
            return None
        client = self._row_to_client(row)
        # The static Grok client must always carry Grok's redirect URI,
        # even if its DB row was seeded before redirect URIs were added
        # (the seed upsert alone proved unreliable in practice).
        if client.client_id == self.static_client_id:
            grok_redirect = AnyUrl(
                "https://grok.com/connectors-oauth-exchange-code/"
            )
            if grok_redirect not in client.redirect_uris:
                client.redirect_uris = list(client.redirect_uris) + [
                    grok_redirect
                ]
        return client

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        """Dynamic Client Registration (RFC 7591)."""
        if not client_info.client_id:
            raise ValueError("No client_id provided")
        if not client_info.redirect_uris:
            raise ValueError("Client must register at least one redirect URI")
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                "INSERT OR REPLACE INTO clients"
                " (client_id, client_secret, redirect_uris, grant_types,"
                "  response_types, scope, token_endpoint_auth_method,"
                "  issued_at, secret_expires_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    client_info.client_id,
                    client_info.client_secret,
                    json.dumps([str(u) for u in client_info.redirect_uris]),
                    json.dumps(client_info.grant_types or ["authorization_code", "refresh_token"]),
                    json.dumps(client_info.response_types or ["code"]),
                    client_info.scope or SCOPE,
                    client_info.token_endpoint_auth_method or "client_secret_post",
                    client_info.client_id_issued_at or int(time.time()),
                    client_info.client_secret_expires_at or 0,
                ),
            )
            await db.commit()

    # -- authorization ----------------------------------------------------

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        """Return the login-page URL Grok's browser is redirected to."""
        state = params.state or secrets.token_urlsafe(16)
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                "INSERT OR REPLACE INTO login_states"
                " (state, client_id, redirect_uri, code_challenge,"
                "  redirect_uri_provided_explicitly, resource, expires_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    state,
                    client.client_id,
                    str(params.redirect_uri),
                    params.code_challenge or "",
                    1 if params.redirect_uri_provided_explicitly else 0,
                    params.resource,
                    time.time() + LOGIN_STATE_TTL,
                ),
            )
            await db.commit()
        return f"{self.server_url}/login?state={state}&client_id={client.client_id}"

    async def get_login_page(self, state: str) -> HTMLResponse:
        html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Home Announcements — Sign in</title>
<style>body{{font-family:sans-serif;max-width:420px;margin:40px auto;padding:0 16px}}
input{{width:100%;padding:10px;margin:6px 0 14px;box-sizing:border-box}}
button{{background:#1a73e8;color:#fff;padding:10px 18px;border:0;cursor:pointer}}</style>
</head><body>
<h2>Home Announcements</h2>
<p>Sign in to let Grok announce messages on your Alexa speakers.</p>
<form method="post" action="{self.server_url}/login" onsubmit="var b=document.getElementById('signin-btn'); b.disabled=true; b.textContent='Signing in…';">
<input type="hidden" name="state" value="{state}">
<label>Username</label><input type="text" name="username" required>
<label>Password</label><input type="password" name="password" required>
<button type="submit" id="signin-btn">Sign in</button>
</form></body></html>"""
        return HTMLResponse(
            content=html,
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate",
                "Pragma": "no-cache",
            },
        )

    async def _login_allowed(self, ip: str) -> bool:
        async with aiosqlite.connect(self.db_path) as db:
            async with db.execute(
                "SELECT failures, locked_until FROM login_attempts WHERE ip = ?",
                (ip,),
            ) as cur:
                row = await cur.fetchone()
        if not row:
            return True
        return time.time() >= row[1]

    async def _record_login_failure(self, ip: str) -> None:
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                "INSERT INTO login_attempts (ip, failures, locked_until)"
                " VALUES (?, 1, 0)"
                " ON CONFLICT(ip) DO UPDATE SET failures = failures + 1",
                (ip,),
            )
            await db.execute(
                "UPDATE login_attempts SET locked_until = ?"
                " WHERE ip = ? AND failures >= ?",
                (time.time() + LOGIN_LOCKOUT_SECONDS, ip, MAX_LOGIN_FAILURES),
            )
            await db.commit()

    async def handle_login_callback(self, request: Request) -> Response:
        """POST /login — verify the password, issue an auth code, redirect."""
        form = await request.form()
        username = form.get("username")
        password = form.get("password")
        state = form.get("state")
        ip = request.client.host if request.client else "unknown"
        if not isinstance(username, str) or not isinstance(password, str) \
                or not isinstance(state, str):
            return HTMLResponse("Missing username, password or state.", status_code=400)
        if not await self._login_allowed(ip):
            return HTMLResponse(
                "Too many failed sign-ins. Try again in a few minutes.",
                status_code=429,
            )
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                "SELECT * FROM login_states WHERE state = ?", (state,)
            ) as cur:
                st = await cur.fetchone()
        if not st or time.time() > st["expires_at"]:
            return HTMLResponse("Sign-in request expired. Start again from Grok.",
                                status_code=400)
        if username != self.username or not bcrypt.checkpw(
            password.encode(), self.password_hash
        ):
            await self._record_login_failure(ip)
            return HTMLResponse("Wrong username or password.", status_code=401)
        code = f"mcp_{secrets.token_hex(16)}"
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                "INSERT INTO auth_codes"
                " (code, client_id, redirect_uri,"
                "  redirect_uri_provided_explicitly, expires_at, scopes,"
                "  code_challenge, resource, subject)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    code,
                    st["client_id"],
                    st["redirect_uri"],
                    st["redirect_uri_provided_explicitly"],
                    time.time() + AUTH_CODE_TTL,
                    json.dumps([SCOPE]),
                    st["code_challenge"],
                    st["resource"],
                    username,
                ),
            )
            await db.execute("DELETE FROM login_states WHERE state = ?", (state,))
            await db.execute("DELETE FROM login_attempts WHERE ip = ?", (ip,))
            await db.commit()
        return RedirectResponse(
            url=construct_redirect_uri(st["redirect_uri"], code=code, state=state),
            status_code=302,
        )

    # -- codes and tokens ---------------------------------------------------

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                "SELECT * FROM auth_codes WHERE code = ?", (authorization_code,)
            ) as cur:
                row = await cur.fetchone()
        if not row:
            return None
        return AuthorizationCode(
            code=row["code"],
            client_id=row["client_id"],
            redirect_uri=AnyUrl(row["redirect_uri"]),
            redirect_uri_provided_explicitly=bool(
                row["redirect_uri_provided_explicitly"]
            ),
            expires_at=row["expires_at"],
            scopes=json.loads(row["scopes"]),
            code_challenge=row["code_challenge"],
            resource=row["resource"],
            subject=row["subject"],
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        async with aiosqlite.connect(self.db_path) as db:
            async with db.execute(
                "SELECT code FROM auth_codes WHERE code = ?",
                (authorization_code.code,),
            ) as cur:
                if not await cur.fetchone():
                    raise ValueError("Invalid authorization code")
            await db.execute(
                "DELETE FROM auth_codes WHERE code = ?", (authorization_code.code,)
            )
            access = f"ann_{secrets.token_hex(24)}"
            refresh = f"annref_{secrets.token_hex(24)}"
            now = int(time.time())
            await db.execute(
                "INSERT INTO access_tokens"
                " (token, client_id, scopes, expires_at, resource, subject)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (access, client.client_id,
                 json.dumps(authorization_code.scopes),
                 now + ACCESS_TOKEN_TTL, authorization_code.resource,
                 authorization_code.subject),
            )
            await db.execute(
                "INSERT INTO refresh_tokens"
                " (token, client_id, scopes, expires_at, subject)"
                " VALUES (?, ?, ?, ?, ?)",
                (refresh, client.client_id,
                 json.dumps(authorization_code.scopes),
                 now + REFRESH_TOKEN_TTL, authorization_code.subject),
            )
            await db.commit()
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=ACCESS_TOKEN_TTL,
            scope=" ".join(authorization_code.scopes),
            refresh_token=refresh,
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                "SELECT * FROM access_tokens WHERE token = ?", (token,)
            ) as cur:
                row = await cur.fetchone()
        if not row:
            return None
        if row["expires_at"] < time.time():
            async with aiosqlite.connect(self.db_path) as db:
                await db.execute(
                    "DELETE FROM access_tokens WHERE token = ?", (token,)
                )
                await db.commit()
            return None
        return AccessToken(
            token=row["token"],
            client_id=row["client_id"],
            scopes=json.loads(row["scopes"]),
            expires_at=row["expires_at"],
            resource=row["resource"],
            subject=row["subject"],
        )

    # Alias for SDK versions that call verify_token instead.
    async def verify_token(self, token: str) -> AccessToken | None:
        return await self.load_access_token(token)

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                "SELECT * FROM refresh_tokens WHERE token = ?", (refresh_token,)
            ) as cur:
                row = await cur.fetchone()
        if not row or row["expires_at"] < time.time():
            return None
        return RefreshToken(
            token=row["token"],
            client_id=row["client_id"],
            scopes=json.loads(row["scopes"]),
            expires_at=row["expires_at"],
            subject=row["subject"],
        )

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        """Rotate the refresh token: old one is deleted, a new pair issued."""
        stored = await self.load_refresh_token(client, refresh_token.token)
        if not stored or stored.client_id != client.client_id:
            raise ValueError("Invalid refresh token")
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                "DELETE FROM refresh_tokens WHERE token = ?",
                (refresh_token.token,),
            )
            access = f"ann_{secrets.token_hex(24)}"
            new_refresh = f"annref_{secrets.token_hex(24)}"
            now = int(time.time())
            await db.execute(
                "INSERT INTO access_tokens"
                " (token, client_id, scopes, expires_at, resource, subject)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (access, client.client_id, json.dumps(scopes),
                 now + ACCESS_TOKEN_TTL, None, stored.subject),
            )
            await db.execute(
                "INSERT INTO refresh_tokens"
                " (token, client_id, scopes, expires_at, subject)"
                " VALUES (?, ?, ?, ?, ?)",
                (new_refresh, client.client_id, json.dumps(scopes),
                 now + REFRESH_TOKEN_TTL, stored.subject),
            )
            await db.commit()
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=ACCESS_TOKEN_TTL,
            scope=" ".join(scopes),
            refresh_token=new_refresh,
        )

    async def revoke_token(
        self, token: str, token_type_hint: str | None = None
    ) -> None:
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute("DELETE FROM access_tokens WHERE token = ?", (token,))
            await db.execute("DELETE FROM refresh_tokens WHERE token = ?", (token,))
            await db.commit()


# ---------------------------------------------------------------------------
# Home Assistant client (REST API, long-lived access token)
# ---------------------------------------------------------------------------

class HomeAssistant:
    """Minimal REST client. Only ever calls the two services below,
    with the two entity IDs hardcoded — there is no way for Grok (or
    anyone calling this service) to reach any other entity or service."""

    def __init__(self, base_url: str, token: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token

    async def call_service(
        self, domain: str, service: str, data: dict[str, Any]
    ) -> None:
        url = f"{self.base_url}/api/services/{domain}/{service}"
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
        }
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post(url, headers=headers, json=data)
        if resp.status_code >= 400:
            raise RuntimeError(
                f"Home Assistant {domain}.{service} failed: "
                f"HTTP {resp.status_code} {resp.text[:200]}"
            )


# ---------------------------------------------------------------------------
# Server construction
# ---------------------------------------------------------------------------

def build_app(cfg: dict[str, Any]):
    """Build the MCP server (exactly one tool) and its Starlette app."""
    provider = AnnounceOAuthProvider(cfg)
    ha = HomeAssistant(str(cfg["ha_url"]), str(cfg["ha_token"]))
    max_len = int(cfg["max_message_length"])
    rate_limit = int(cfg["rate_limit_seconds"])
    public_url = str(cfg["public_url"])
    last_call = {"at": 0.0}
    lock = asyncio.Lock()

    auth_settings = AuthSettings(
        issuer_url=public_url,
        resource_server_url=f"{public_url}/mcp",
        required_scopes=[SCOPE],
        client_registration_options=ClientRegistrationOptions(
            enabled=True, valid_scopes=[SCOPE], default_scopes=[SCOPE]
        ),
        revocation_options=RevocationOptions(enabled=True),
    )

    mcp = MCPServer(
        name="Home Announcements",
        instructions=(
            "Use the announce_message tool whenever the user asks to announce, "
            "broadcast or tell the house something, or to pass a spoken "
            "message to the people at home via the Alexa speakers. "
            "Always call this tool for such requests — replying with the "
            "message text in chat does NOT announce it, only this tool "
            "speaks it aloud at home. "
            "This is the only tool this server provides."
        ),
        auth_server_provider=provider,
        auth=auth_settings,
    )

    @mcp.tool()
    async def announce_message(
        message: Annotated[
            str,
            Field(
                description=(
                    "The exact message to announce on the Alexa speakers, "
                    "as the user spoke it. Keep it short — one or two "
                    "sentences, under 200 characters."
                )
            ),
        ],
    ) -> str:
        """Announce a message on all Alexa Echo speakers in the home.

        Always use this tool when the user asks to announce something,
        tell the house something, or broadcast a spoken message to the
        people at home. Do NOT just repeat the message back in chat —
        replying with the text does not announce it. Only calling this
        tool speaks the message aloud on every Echo speaker.
        """
        text = re.sub(r"[\x00-\x1f\x7f]", "", message or "").strip()
        if not text:
            return "I need a message to announce — what should I say?"
        if len(text) > max_len:
            return (
                f"That message is {len(text)} characters, and I can only "
                f"announce up to {max_len}. Please say a shorter version."
            )
        async with lock:
            now = time.time()
            if now - last_call["at"] < rate_limit:
                wait = int(rate_limit - (now - last_call["at"]))
                return f"Please wait {wait} more seconds before the next announcement."
            last_call["at"] = now
            # 1. Record the message in the helper (visible in HA, and the
            #    existing fixed "Alexa Announce" action can re-announce it).
            await ha.call_service(
                "input_text", "set_value",
                {"entity_id": ANNOUNCE_ENTITY, "value": text},
            )
            # 2. Announce it on all Echo devices.
            await ha.call_service(
                "notify", "send_message",
                {"entity_id": NOTIFY_ENTITY, "message": text},
            )
        return f"Announced on all Alexa speakers: “{text}”"

    # The MCP transport rejects Host headers it does not recognise (DNS
    # rebinding protection). Behind NGINX the Host is the public DuckDNS
    # name, so allow it explicitly (plus localhost for local checks).
    _public_host = urlparse(public_url).hostname or ""
    _allowed_hosts = sorted(
        {h for h in (_public_host, "localhost", "127.0.0.1") if h}
    )
    app = mcp.streamable_http_app(
        transport_security=TransportSecuritySettings(
            allowed_hosts=_allowed_hosts,
        ),
    )

    async def login_get(request: Request) -> Response:
        state = request.query_params.get("state", "")
        if not state:
            return HTMLResponse("Missing state parameter.", status_code=400)
        return await provider.get_login_page(state)

    async def login_post(request: Request) -> Response:
        return await provider.handle_login_callback(request)

    async def health(request: Request) -> Response:
        return JSONResponse({"status": "ok", "tools": ["announce_message"]})

    async def index(request: Request) -> Response:
        return HTMLResponse(
            "<h1>Home Announcements</h1>"
            "<p>Single-tool MCP server. Tool: <code>announce_message</code>.</p>"
            f"<p>MCP endpoint: <code>{public_url}/mcp</code></p>"
            f"<p>Authorization server: <code>{public_url}/.well-known/"
            "oauth-authorization-server</code></p>"
        )

    app.routes.append(Route("/login", endpoint=login_get, methods=["GET"]))
    app.routes.append(Route("/login", endpoint=login_post, methods=["POST"]))
    app.routes.append(Route("/health", endpoint=health, methods=["GET"]))
    app.routes.append(Route("/", endpoint=index, methods=["GET"]))
    return provider, app


async def main_async(cfg: dict[str, Any]) -> None:
    provider, app = build_app(cfg)
    await provider.init_db()
    log.info("Grok Announce listening on port %s", cfg["port"])
    config = uvicorn.Config(
        app,
        host="0.0.0.0",
        port=int(cfg["port"]),
        log_level="info",
        proxy_headers=True,          # behind NGINX; honour X-Forwarded-*
        forwarded_allow_ips="*",     # container is only reachable via NGINX
    )
    server = uvicorn.Server(config)
    await server.serve()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(main_async(load_config()))
