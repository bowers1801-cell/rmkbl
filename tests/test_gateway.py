"""Gateway tests, run over HTTP against the real app with a stand-in notes server."""
import asyncio
import base64
import hashlib
import time
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from mcp.server import MCPServer
from starlette.testclient import TestClient

import gateway

URL = "https://gateway.example"
CALLBACK = gateway.CLAUDE_REDIRECT_URIS[0]
VERIFIER = "v" * 64
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")
CFG = gateway.Config(
    public_url=URL,
    client_id="test-client-id-0000",
    client_secret="test-client-secret-" + "0" * 20,
    owner_password="test-owner-password",
    signing_key="test-signing-key-" + "0" * 20,
)
INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"},
    },
}


@pytest.fixture
def client():
    app = gateway.build_app(MCPServer("stand-in"), CFG)
    with TestClient(app, base_url=URL, follow_redirects=False) as c:
        yield c


def authorize(client, **overrides):
    params = {
        "response_type": "code",
        "client_id": CFG.client_id,
        "redirect_uri": CALLBACK,
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "state": "xyz",
    } | overrides
    return client.get("/authorize", params={k: v for k, v in params.items() if v is not None})


def start_login(client) -> str:
    return parse_qs(urlparse(authorize(client).headers["location"]).query)["txn"][0]


def submit(client, txn, password=CFG.owner_password, action="allow"):
    return client.post("/login", data={"txn": txn, "password": password, "action": action})


def get_code(client) -> str:
    return parse_qs(urlparse(submit(client, start_login(client)).headers["location"]).query)["code"][0]


def exchange(client, auth_code, **overrides):
    data = {
        "grant_type": "authorization_code",
        "code": auth_code,
        "redirect_uri": CALLBACK,
        "client_id": CFG.client_id,
        "client_secret": CFG.client_secret,
        "code_verifier": VERIFIER,
    } | overrides
    return client.post("/token", data=data)


def refresh(client, token):
    return client.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": token,
            "client_id": CFG.client_id,
            "client_secret": CFG.client_secret,
        },
    )


def call_mcp(client, token=None, **headers):
    headers = {"Accept": "application/json, text/event-stream"} | headers
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return client.post("/mcp", json=INIT, headers=headers)


def claims(**overrides):
    now = int(time.time())
    return {
        "iss": URL,
        "aud": f"{URL}/mcp",
        "sub": "owner",
        "cid": CFG.client_id,
        "scope": gateway.SCOPE,
        "typ": "access",
        "iat": now,
        "exp": now + 600,
        "auth_time": now,
    } | overrides


def sign(key=CFG.signing_key, algorithm="HS256", **overrides):
    return jwt.encode(claims(**overrides), key, algorithm=algorithm)


# ---- the owner gets in ---------------------------------------------------------


def test_owner_can_log_in_and_reach_mcp(client):
    tokens = exchange(client, get_code(client)).json()
    assert call_mcp(client, tokens["access_token"]).status_code == 200
    renewed = refresh(client, tokens["refresh_token"]).json()
    assert call_mcp(client, renewed["access_token"]).status_code == 200


def test_login_returns_state_to_claude(client):
    location = submit(client, start_login(client)).headers["location"]
    assert location.startswith(CALLBACK)
    assert parse_qs(urlparse(location).query)["state"] == ["xyz"]


def test_client_secret_works_in_basic_header(client):
    basic = base64.b64encode(f"{CFG.client_id}:{CFG.client_secret}".encode()).decode()
    data = {
        "grant_type": "authorization_code",
        "code": get_code(client),
        "redirect_uri": CALLBACK,
        "client_id": CFG.client_id,
        "code_verifier": VERIFIER,
    }
    assert client.post("/token", data=data, headers={"Authorization": f"Basic {basic}"}).status_code == 200


# ---- forged and misused tokens -------------------------------------------------


def test_well_formed_token_is_accepted(client):
    """Proves the forgeries below fail for their stated reason, not because sign() is broken."""
    assert call_mcp(client, sign()).status_code == 200


@pytest.mark.parametrize(
    "token",
    [
        None,
        "garbage",
        sign(key="attacker-key-" + "0" * 30),
        sign(key="", algorithm="none"),
        sign(exp=int(time.time()) - 10),
        sign(aud="https://other.example/mcp"),
        sign(iss="https://other.example"),
        sign(sub="someone-else"),
        sign(cid="other-client"),
        sign(typ="refresh"),
        sign(scope="something.else"),
    ],
    ids=["missing", "garbage", "wrong-key", "alg-none", "expired", "audience", "issuer", "subject", "client",
         "refresh-as-access", "scope"],
)
def test_bad_token_is_refused(client, token):
    assert call_mcp(client, token).status_code in (401, 403)


def test_access_token_cannot_be_used_to_refresh(client):
    assert refresh(client, sign()).status_code == 400


def test_unknown_host_and_origin_are_refused(client):
    assert call_mcp(client, sign(), Host="evil.example").status_code == 421
    assert call_mcp(client, sign(), Origin="https://evil.example").status_code == 403


# ---- the OAuth flow ------------------------------------------------------------


def test_registration_is_off(client):
    assert client.post("/register", json={"redirect_uris": ["https://evil.example"]}).status_code == 404


@pytest.mark.parametrize("overrides", [{"redirect_uri": "https://evil.example/cb"}, {"client_id": "unknown"}])
def test_authorize_never_redirects_for_a_bad_client(client, overrides):
    response = authorize(client, **overrides)
    assert response.status_code == 400
    assert "location" not in response.headers


@pytest.mark.parametrize("overrides", [{"code_challenge": None}, {"code_challenge_method": "plain"}])
def test_pkce_is_required(client, overrides):
    location = authorize(client, **overrides).headers["location"]
    assert "error=invalid_request" in location
    assert "txn=" not in location


@pytest.mark.parametrize(
    ("overrides", "status"),
    [
        ({"client_secret": "wrong"}, 401),
        ({"client_id": "unknown"}, 401),
        ({"code_verifier": "x" * 64}, 400),
        ({"redirect_uri": gateway.CLAUDE_REDIRECT_URIS[1]}, 400),
        ({"code": "guess"}, 400),
    ],
)
def test_code_exchange_refuses_wrong_details(client, overrides, status):
    assert exchange(client, get_code(client), **overrides).status_code == status


def test_code_works_once(client):
    code = get_code(client)
    assert exchange(client, code).status_code == 200
    assert exchange(client, code).status_code == 400


def test_code_expires(client, monkeypatch):
    code = get_code(client)
    later = time.time() + gateway.CODE_TTL + 1
    monkeypatch.setattr(gateway.time, "time", lambda: later)
    assert exchange(client, code).status_code == 400


# ---- the login page ------------------------------------------------------------


def test_wrong_password_gets_no_code(client):
    response = submit(client, start_login(client), password="wrong")
    assert response.status_code == 401
    assert "location" not in response.headers


def test_repeated_wrong_passwords_lock_out_even_the_right_one(client):
    txn = start_login(client)
    for _ in range(gateway.MAX_FAILURES):
        submit(client, txn, password="wrong")
    assert submit(client, txn).status_code == 429


def test_deny_gives_claude_an_error_not_a_code(client):
    query = parse_qs(urlparse(submit(client, start_login(client), action="deny").headers["location"]).query)
    assert query["error"] == ["access_denied"]
    assert "code" not in query


def test_login_link_must_be_real_and_works_once(client):
    assert submit(client, "made-up").status_code == 400
    txn = start_login(client)
    assert submit(client, txn).status_code == 302
    assert submit(client, txn).status_code == 400


def test_login_page_cannot_be_framed_or_cached(client):
    headers = client.get("/login", params={"txn": start_login(client)}).headers
    assert headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert headers["cache-control"] == "no-store"


# ---- how long a login lasts ----------------------------------------------------


def test_refreshing_cannot_outlive_the_session():
    provider = gateway.OwnerOnlyProvider(CFG)
    auth_time = int(time.time()) - gateway.SESSION_TTL + 60
    tokens = provider._issue(CFG.client_id, [gateway.SCOPE], auth_time)
    for token, typ in ((tokens.access_token, "access"), (tokens.refresh_token, "refresh")):
        assert provider._decode(token, typ)["exp"] == auth_time + gateway.SESSION_TTL


def test_refresh_keeps_the_original_login_time(client):
    auth_time = int(time.time()) - 1000
    renewed = refresh(client, sign(typ="refresh", auth_time=auth_time)).json()["refresh_token"]
    assert jwt.decode(renewed, options={"verify_signature": False})["auth_time"] == auth_time


def test_refresh_is_refused_after_the_session_ends(client):
    ended = int(time.time()) - gateway.SESSION_TTL - 1
    assert refresh(client, sign(typ="refresh", auth_time=ended)).status_code == 400


# ---- read-only and configuration -----------------------------------------------


def test_real_notes_server_only_offers_reviewed_tools(monkeypatch):
    monkeypatch.setenv("REMARKABLE_READ_ONLY", "1")
    from remarkable_mcp.server import mcp

    asyncio.run(gateway.assert_read_only(mcp))
    assert {tool.name for tool in asyncio.run(mcp.list_tools())} == gateway.READ_ONLY_TOOLS


def test_gateway_refuses_a_server_with_an_unreviewed_tool():
    server = MCPServer("stand-in")

    @server.tool()
    def remarkable_delete() -> str:
        return "deleted"

    with pytest.raises(SystemExit, match="remarkable_delete"):
        asyncio.run(gateway.assert_read_only(server))


@pytest.mark.parametrize("name", ["OAUTH_CLIENT_ID", "OAUTH_CLIENT_SECRET", "OWNER_PASSWORD", "SIGNING_KEY"])
def test_short_secrets_stop_startup(monkeypatch, name):
    monkeypatch.setenv("PUBLIC_URL", URL)
    for key in ("OAUTH_CLIENT_ID", "OAUTH_CLIENT_SECRET", "OWNER_PASSWORD", "SIGNING_KEY"):
        monkeypatch.setenv(key, "x" * 40)
    gateway.Config.from_env()
    monkeypatch.setenv(name, "short")
    with pytest.raises(SystemExit, match=name):
        gateway.Config.from_env()


def test_plain_http_address_stops_startup(monkeypatch):
    monkeypatch.setenv("PUBLIC_URL", "http://gateway.example")
    with pytest.raises(SystemExit, match="https"):
        gateway.Config.from_env()
