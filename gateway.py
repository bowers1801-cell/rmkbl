"""Login-protected gateway for remarkable-mcp.

Security model
--------------
* Every /mcp request needs a Bearer access token. No token -> 401.
* Tokens come only from this server's own OAuth flow:
    1. Exactly ONE pre-registered client (OAUTH_CLIENT_ID / OAUTH_CLIENT_SECRET).
       Dynamic client registration is OFF, so nobody can register their own app.
    2. Redirects only to Claude's callback URLs (no open redirects).
    3. PKCE (S256) required, auth codes are single-use and expire in 5 minutes.
    4. The person approving must type OWNER_PASSWORD on the login page.
       Repeated wrong passwords lock the login page.
* Access tokens are HS256-signed (SIGNING_KEY), 1 hour, bound to this server's
  /mcp URL. Refresh tokens last 30 days, and no login outlives SESSION_TTL however
  often it is refreshed. Rotating SIGNING_KEY logs everything out.
* The reMarkable server underneath runs read-only, and the gateway refuses to start
  if that server exposes any tool that is not in READ_ONLY_TOOLS.
"""
from __future__ import annotations

import asyncio
import contextvars
import hmac
import html
import os
import secrets
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

import jwt
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    ProviderTokenVerifier,
    RefreshToken,
    TokenError,
    construct_redirect_uri,
)
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyHttpUrl, AnyUrl
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

CLAUDE_REDIRECT_URIS = [
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
]
SCOPE = "remarkable.read"
ACCESS_TTL = 60 * 60  # 1 hour
REFRESH_TTL = 60 * 60 * 24 * 30  # 30 days
SESSION_TTL = 60 * 60 * 24 * 90  # the password must be typed again after 90 days
CODE_TTL = 5 * 60  # 5 minutes
PENDING_TTL = 10 * 60  # login page must be completed within 10 minutes
MAX_FAILURES = 5  # wrong passwords allowed per window
FAILURE_WINDOW = 15 * 60
LOCKOUT = 60 * 60

# Every tool here was reviewed as unable to change the tablet. A new upstream tool stops
# startup until someone reviews it and adds it, so a version bump can't add write access.
READ_ONLY_TOOLS = frozenset(
    {
        "remarkable_browse",
        "remarkable_canvas",
        "remarkable_export",  # writes a file on the server, never to the tablet
        "remarkable_image",
        "remarkable_read",
        "remarkable_recent",
        "remarkable_search",
        "remarkable_status",
    }
)

# Which client-auth method the current /token request used (Basic header vs form).
_auth_method: contextvars.ContextVar[str] = contextvars.ContextVar("auth_method", default="client_secret_post")


@dataclass
class Config:
    public_url: str  # e.g. https://my-service.onrender.com (no trailing slash)
    client_id: str
    client_secret: str
    owner_password: str
    signing_key: str

    @classmethod
    def from_env(cls) -> Config:
        def need(name: str, min_len: int) -> str:
            value = os.environ.get(name, "").strip()
            if len(value) < min_len:
                raise SystemExit(f"[gateway] {name} must be set and at least {min_len} characters.")
            return value

        public_url = os.environ.get("PUBLIC_URL", "").strip().rstrip("/")
        if not public_url and os.environ.get("RENDER_EXTERNAL_URL"):
            public_url = os.environ["RENDER_EXTERNAL_URL"].rstrip("/")
        if not public_url.startswith("https://"):
            raise SystemExit("[gateway] PUBLIC_URL must be the https:// address of this service.")
        return cls(
            public_url=public_url,
            client_id=need("OAUTH_CLIENT_ID", 16),
            client_secret=need("OAUTH_CLIENT_SECRET", 32),
            owner_password=need("OWNER_PASSWORD", 16),
            signing_key=need("SIGNING_KEY", 32),
        )

    @property
    def resource_url(self) -> str:
        return f"{self.public_url}/mcp"


@dataclass
class _Pending:
    client_id: str
    params: AuthorizationParams
    created: float = field(default_factory=time.time)


class OwnerOnlyProvider:
    """OAuth authorization server that only ever issues tokens to the owner."""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self._pending: dict[str, _Pending] = {}
        self._codes: dict[str, AuthorizationCode] = {}
        self._failures: list[float] = []
        self._locked_until = 0.0

    # ---- client ---------------------------------------------------------
    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        if not hmac.compare_digest(client_id.encode(), self.cfg.client_id.encode()):
            return None
        return OAuthClientInformationFull(
            client_id=self.cfg.client_id,
            client_secret=self.cfg.client_secret,
            client_name="Claude",
            redirect_uris=[AnyUrl(u) for u in CLAUDE_REDIRECT_URIS],
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            token_endpoint_auth_method=_auth_method.get(),
            scope=SCOPE,
        )

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        raise PermissionError("Dynamic client registration is disabled.")

    # ---- authorize: park the request, send the browser to our login page --
    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        self._sweep()
        txn = secrets.token_urlsafe(32)
        self._pending[txn] = _Pending(client_id=client.client_id, params=params)
        return f"{self.cfg.public_url}/login?{urlencode({'txn': txn})}"

    # ---- login page support ----------------------------------------------
    def locked(self) -> bool:
        return time.time() < self._locked_until

    def check_password(self, attempt: str) -> bool:
        now = time.time()
        if self.locked():
            return False
        ok = hmac.compare_digest(attempt.encode(), self.cfg.owner_password.encode())
        if not ok:
            self._failures = [t for t in self._failures if now - t < FAILURE_WINDOW] + [now]
            if len(self._failures) >= MAX_FAILURES:
                self._locked_until = now + LOCKOUT
                self._failures = []
        return ok

    def pending(self, txn: str) -> _Pending | None:
        self._sweep()
        return self._pending.get(txn)

    def complete(self, txn: str) -> str | None:
        """Owner approved: turn the parked request into a one-time code redirect."""
        p = self._pending.pop(txn, None)
        if p is None:
            return None
        code = secrets.token_urlsafe(32)
        self._codes[code] = AuthorizationCode(
            code=code,
            scopes=p.params.scopes or [SCOPE],
            expires_at=time.time() + CODE_TTL,
            client_id=p.client_id,
            code_challenge=p.params.code_challenge,
            redirect_uri=p.params.redirect_uri,
            redirect_uri_provided_explicitly=p.params.redirect_uri_provided_explicitly,
            resource=p.params.resource,
            subject="owner",
        )
        return construct_redirect_uri(
            str(p.params.redirect_uri), code=code, state=p.params.state, iss=self.cfg.public_url
        )

    def deny(self, txn: str) -> str | None:
        p = self._pending.pop(txn, None)
        if p is None:
            return None
        return construct_redirect_uri(str(p.params.redirect_uri), error="access_denied", state=p.params.state)

    def _sweep(self) -> None:
        now = time.time()
        self._pending = {k: v for k, v in self._pending.items() if now - v.created < PENDING_TTL}
        self._codes = {k: v for k, v in self._codes.items() if v.expires_at > now}

    # ---- codes & tokens ---------------------------------------------------
    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str):
        self._sweep()
        code = self._codes.get(authorization_code)
        if code and code.client_id == client.client_id:
            return code
        return None

    async def exchange_authorization_code(self, client: OAuthClientInformationFull, authorization_code) -> OAuthToken:
        # Single use: remove before issuing.
        if self._codes.pop(authorization_code.code, None) is None:
            raise TokenError(error="invalid_grant", error_description="code already used")
        return self._issue(client.client_id, authorization_code.scopes)

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str):
        claims = self._decode(refresh_token, "refresh")
        if not claims or claims.get("cid") != client.client_id:
            return None
        return RefreshToken(
            token=refresh_token,
            client_id=client.client_id,
            scopes=claims.get("scope", SCOPE).split(),
            expires_at=int(claims["exp"]),
            resource=self.cfg.resource_url,
            subject="owner",
        )

    async def exchange_refresh_token(self, client, refresh_token, scopes: list[str]) -> OAuthToken:
        claims = self._decode(refresh_token.token, "refresh")
        if not claims:
            raise TokenError(error="invalid_grant", error_description="refresh token is not valid")
        auth_time = int(claims["auth_time"])
        if time.time() >= auth_time + SESSION_TTL:
            raise TokenError(error="invalid_grant", error_description="login has expired")
        return self._issue(client.client_id, scopes or refresh_token.scopes, auth_time)

    async def load_access_token(self, token: str) -> AccessToken | None:
        claims = self._decode(token, "access")
        if not claims:
            return None
        return AccessToken(
            token=token,
            client_id=claims["cid"],
            scopes=claims.get("scope", SCOPE).split(),
            expires_at=int(claims["exp"]),
            resource=self.cfg.resource_url,
            subject="owner",
        )

    async def revoke_token(self, token) -> None:
        # Stateless tokens: rotate SIGNING_KEY to revoke everything.
        return None

    def _issue(self, client_id: str, scopes: list[str], auth_time: int | None = None) -> OAuthToken:
        """Sign a token pair. auth_time is when the owner last typed the password."""
        now = int(time.time())
        auth_time = now if auth_time is None else auth_time
        session_end = auth_time + SESSION_TTL
        scope = " ".join(scopes) or SCOPE

        def sign(typ: str, ttl: int) -> str:
            return jwt.encode(
                {
                    "iss": self.cfg.public_url,
                    "aud": self.cfg.resource_url,
                    "sub": "owner",
                    "cid": client_id,
                    "scope": scope,
                    "typ": typ,
                    "iat": now,
                    "exp": min(now + ttl, session_end),
                    "auth_time": auth_time,
                    "jti": secrets.token_urlsafe(12),
                },
                self.cfg.signing_key,
                algorithm="HS256",
            )

        return OAuthToken(
            access_token=sign("access", ACCESS_TTL),
            expires_in=min(ACCESS_TTL, session_end - now),
            scope=scope,
            refresh_token=sign("refresh", REFRESH_TTL),
        )

    def _decode(self, token: str, typ: str) -> dict[str, Any] | None:
        try:
            claims = jwt.decode(
                token,
                self.cfg.signing_key,
                algorithms=["HS256"],  # never accept "none" or other algs
                audience=self.cfg.resource_url,
                issuer=self.cfg.public_url,
                options={"require": ["exp", "iat", "aud", "iss", "sub", "typ", "cid", "auth_time"]},
            )
        except jwt.PyJWTError:
            return None
        if claims.get("typ") != typ or claims.get("sub") != "owner":
            return None
        if not hmac.compare_digest(str(claims.get("cid")).encode(), self.cfg.client_id.encode()):
            return None
        return claims


# ---- login page -------------------------------------------------------------
_SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _page(body: str, status: int = 200) -> HTMLResponse:
    doc = f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>Notes access</title>
<style>body{{font-family:system-ui,sans-serif;max-width:420px;margin:12vh auto;padding:0 16px}}
input,button{{font-size:16px;padding:10px;width:100%;box-sizing:border-box;margin-top:8px}}
.row{{display:flex;gap:8px}} .err{{color:#b00020}}</style></head><body>{body}</body></html>"""
    return HTMLResponse(doc, status_code=status, headers=_SECURITY_HEADERS)


def login_routes(provider: OwnerOnlyProvider) -> list[Route]:
    def form(txn: str, error: str = "") -> HTMLResponse:
        err = f'<p class="err">{html.escape(error)}</p>' if error else ""
        return _page(
            f"""<h2>Allow Claude to read your reMarkable notes?</h2>{err}
<form method="post" action="/login"><input type="hidden" name="txn" value="{html.escape(txn)}">
<input type="password" name="password" placeholder="Owner password" autocomplete="current-password" required autofocus>
<div class="row"><button name="action" value="deny">Deny</button><button name="action" value="allow">Allow</button></div>
</form>""",
            status=401 if error else 200,
        )

    async def login(request: Request) -> Response:
        if request.method == "GET":
            txn = request.query_params.get("txn", "")
            if not provider.pending(txn):
                return _page("<p>This sign-in link expired. Start again from Claude.</p>", 400)
            if provider.locked():
                return _page("<p>Too many wrong passwords. Try again in an hour.</p>", 429)
            return form(txn)

        data = await request.form()
        txn = str(data.get("txn", ""))
        if not provider.pending(txn):
            return _page("<p>This sign-in link expired. Start again from Claude.</p>", 400)
        if data.get("action") == "deny":
            target = provider.deny(txn)
            return RedirectResponse(target, status_code=302, headers=_SECURITY_HEADERS)
        if provider.locked():
            return _page("<p>Too many wrong passwords. Try again in an hour.</p>", 429)
        if not provider.check_password(str(data.get("password", ""))):
            if provider.locked():
                return _page("<p>Too many wrong passwords. Locked for an hour.</p>", 429)
            return form(txn, "Wrong password.")
        target = provider.complete(txn)
        if target is None:
            return _page("<p>This sign-in link expired. Start again from Claude.</p>", 400)
        return RedirectResponse(target, status_code=302, headers=_SECURITY_HEADERS)

    async def health(_: Request) -> Response:
        return PlainTextResponse("ok")

    return [
        Route("/login", login, methods=["GET", "POST"]),
        Route("/healthz", health, methods=["GET"]),
    ]


class ClientAuthMethodMiddleware:
    """Lets Claude authenticate at /token with either a Basic header or form fields."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            auth = dict(scope.get("headers", [])).get(b"authorization", b"")
            token = _auth_method.set("client_secret_basic" if auth.startswith(b"Basic ") else "client_secret_post")
            try:
                await self.app(scope, receive, send)
            finally:
                _auth_method.reset(token)
            return
        await self.app(scope, receive, send)


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                existing = {k.lower() for k, _ in headers}
                for k, v in (
                    (b"strict-transport-security", b"max-age=31536000"),
                    (b"x-content-type-options", b"nosniff"),
                    (b"referrer-policy", b"no-referrer"),
                ):
                    if k not in existing:
                        headers.append((k, v))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_wrapper)


def build_app(mcp_server, cfg: Config) -> ASGIApp:
    """Wrap an MCPServer's Streamable HTTP app with owner-only OAuth."""
    provider = OwnerOnlyProvider(cfg)
    auth = AuthSettings(
        issuer_url=AnyHttpUrl(cfg.public_url),
        resource_server_url=AnyHttpUrl(cfg.resource_url),
        validate_token_resource=True,
        required_scopes=[SCOPE],
        client_registration_options=ClientRegistrationOptions(enabled=False, valid_scopes=[SCOPE], default_scopes=[SCOPE]),
        revocation_options=RevocationOptions(enabled=False),
    )
    host = cfg.public_url.removeprefix("https://")
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[host],
        allowed_origins=["https://claude.ai", "https://claude.com", cfg.public_url],
    )
    app = mcp_server._lowlevel_server.streamable_http_app(
        streamable_http_path="/mcp",
        transport_security=security,
        host=host,
        auth=auth,
        token_verifier=ProviderTokenVerifier(provider),
        auth_server_provider=provider,
        custom_starlette_routes=login_routes(provider),
    )
    app.state.provider = provider
    wrapped = SecurityHeadersMiddleware(ClientAuthMethodMiddleware(app))
    wrapped.state = app.state  # type: ignore[attr-defined]
    wrapped.inner = app  # type: ignore[attr-defined]
    return wrapped


async def assert_read_only(mcp_server) -> None:
    """Fail closed if the server underneath offers a tool nobody has reviewed."""
    unknown = sorted({tool.name for tool in await mcp_server.list_tools()} - READ_ONLY_TOOLS)
    if unknown:
        raise SystemExit(f"[gateway] Refusing to start, unreviewed tools: {', '.join(unknown)}")


def main() -> None:
    import uvicorn

    cfg = Config.from_env()
    if not os.environ.get("REMARKABLE_TOKEN", "").strip():
        raise SystemExit("[gateway] REMARKABLE_TOKEN must be set. Run register.py on your computer to get one.")
    os.environ["REMARKABLE_READ_ONLY"] = "1"  # must be set before importing the server
    from remarkable_mcp.server import mcp

    asyncio.run(assert_read_only(mcp))
    app = build_app(mcp, cfg)
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "10000")),
        proxy_headers=True,
        forwarded_allow_ips="*",
        server_header=False,
        log_level="info",
    )


if __name__ == "__main__":
    main()
