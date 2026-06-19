"""API hardening: host allowlist, CSRF/origin checks, and bearer-token auth.

Voicebox historically trusted anything that could reach ``127.0.0.1:17493``.
That assumption breaks for (a) malicious web pages the user happens to visit
and (b) remote-mode binds on a non-loopback interface. This module adds three
layers that close the trust boundary without breaking the local-first desktop
flow:

  1. **Host-header allowlist** — rejects requests whose ``Host`` is an
     attacker-controlled name, defeating DNS-rebinding (AUDIT S2).
  2. **Origin allowlist on unsafe methods** — rejects cross-origin
     ``POST/PUT/PATCH/DELETE`` from disallowed origins, defeating drive-by
     browser CSRF (AUDIT S2). Same-origin and non-browser callers are allowed.
  3. **Bearer-token auth** — required whenever the server is bound to a
     non-loopback interface (remote mode), optional on loopback by default
     (preserving the documented single-user local trust model). Force it on
     anywhere with ``VOICEBOX_REQUIRE_AUTH=1`` (AUDIT S1/S3).

The token is auto-generated and persisted in the data dir. Clients present it
via ``Authorization: Bearer <token>``, the ``X-Voicebox-Token`` header, or a
``?token=`` query parameter (the latter for media ``<audio src>`` and SSE
``EventSource`` URLs, which cannot set request headers).
"""

from __future__ import annotations

import contextlib
import hmac
import ipaddress
import logging
import os
import secrets
from urllib.parse import urlsplit

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from . import config

logger = logging.getLogger(__name__)

TOKEN_FILE = "auth_token"
TOKEN_ENV = "VOICEBOX_AUTH_TOKEN"

# Unsafe (state-changing) HTTP methods get the CSRF/origin check.
_UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# Cross-origin requests are only allowed from these origins (in addition to
# same-origin, which is never CSRF). Mirrors the CORS allowlist in app.py.
_ALLOWED_ORIGINS_DEFAULT = (
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:17493",
    "http://127.0.0.1:17493",
    "tauri://localhost",
    "https://tauri.localhost",
    "http://tauri.localhost",
)

# Paths served without a token so the SPA shell and health checks load even
# when auth is enforced (the shell carries no secrets; API calls it makes
# still require the token).
_PUBLIC_EXACT = frozenset({"/", "/favicon.ico", "/index.html"})
_PUBLIC_PREFIXES = ("/assets/", "/health")

_cached_token: str | None = None


def get_or_create_token() -> str:
    """Return the API token, generating and persisting one on first use.

    Precedence: ``VOICEBOX_AUTH_TOKEN`` env var (lets operators inject a token
    for remote deployments) → persisted ``{data_dir}/auth_token`` → freshly
    generated. The file is created ``0600`` where the OS supports it.
    """
    global _cached_token
    env_token = os.environ.get(TOKEN_ENV, "").strip()
    if env_token:
        _cached_token = env_token
        return env_token
    if _cached_token:
        return _cached_token

    token_path = config.get_data_dir() / TOKEN_FILE
    try:
        if token_path.exists():
            existing = token_path.read_text(encoding="utf-8").strip()
            if existing:
                _cached_token = existing
                return existing
    except OSError as e:
        logger.warning("Could not read auth token file: %s", e)

    token = secrets.token_urlsafe(32)
    try:
        token_path.parent.mkdir(parents=True, exist_ok=True)
        token_path.write_text(token, encoding="utf-8")
        with contextlib.suppress(OSError):
            os.chmod(token_path, 0o600)  # Windows / restricted FS — best effort.
    except OSError as e:
        # Can't persist (read-only FS): keep it in-process for this run.
        logger.warning("Could not persist auth token, using ephemeral token: %s", e)
    _cached_token = token
    return token


def _allowed_origins() -> frozenset[str]:
    env_origins = os.environ.get("VOICEBOX_CORS_ORIGINS", "")
    extra = tuple(o.strip() for o in env_origins.split(",") if o.strip())
    return frozenset(_ALLOWED_ORIGINS_DEFAULT + extra)


def _allowed_hosts() -> frozenset[str]:
    """Extra hostnames (no port) permitted in the Host header."""
    env_hosts = os.environ.get("VOICEBOX_ALLOWED_HOSTS", "")
    return frozenset(h.strip().lower() for h in env_hosts.split(",") if h.strip())


def _host_is_allowed(host_header: str) -> bool:
    """Validate the Host header against DNS-rebinding.

    Allowed: loopback names/IPs, any IP-literal host (rebinding attacks rely on
    a *hostname* that re-resolves to 127.0.0.1, not on a raw IP the victim
    typed), and any name in ``VOICEBOX_ALLOWED_HOSTS``. An empty Host (HTTP/1.0)
    is allowed — it can't be steered by a rebinding attacker.
    """
    if not host_header:
        return True
    hostname = host_header.rsplit(":", 1)[0].strip().lower()
    # Strip IPv6 brackets, e.g. "[::1]:17493".
    hostname = hostname.strip("[]")
    if hostname in ("localhost", ""):
        return True
    if hostname in _allowed_hosts():
        return True
    try:
        ipaddress.ip_address(hostname)
        return True  # Raw IP literal — not a rebinding vector.
    except ValueError:
        return False


def _origin_is_allowed(origin: str, host_header: str) -> bool:
    """Allow same-origin and explicitly-allowlisted cross-origin requests."""
    if not origin or origin == "null":
        # No Origin → non-browser client (curl, MCP) or a same-origin
        # navigation. Not a CSRF vector on its own; token auth still applies.
        return True
    if origin in _allowed_origins():
        return True
    # Same-origin: the request's Origin host:port matches the Host header.
    try:
        parts = urlsplit(origin)
        origin_host = parts.netloc.lower()
    except ValueError:
        return False
    return bool(host_header) and origin_host == host_header.strip().lower()


def _is_public_path(path: str) -> bool:
    if path in _PUBLIC_EXACT:
        return True
    return any(path.startswith(p) for p in _PUBLIC_PREFIXES)


def _request_token(request: Request) -> str | None:
    """Extract a presented token from header or query string."""
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    header_token = request.headers.get("x-voicebox-token")
    if header_token:
        return header_token.strip()
    qs = request.query_params.get("token")
    if qs:
        return qs.strip()
    return None


def _token_ok(request: Request) -> bool:
    presented = _request_token(request)
    if not presented:
        return False
    return hmac.compare_digest(presented, get_or_create_token())


def _client_is_remote(request: Request) -> bool:
    """True when the request comes from a real, non-loopback IP.

    This is a belt-and-suspenders check so auth is required for off-host
    callers even if the server was started in a way that bypassed
    ``config.set_bind_host`` (e.g. ``uvicorn backend.main:app --host 0.0.0.0``).
    Non-IP client hosts (test harnesses) and missing clients are treated as
    local so they don't spuriously demand a token.
    """
    client = request.client
    if client is None or not client.host:
        return False
    try:
        return not ipaddress.ip_address(client.host).is_loopback
    except ValueError:
        return False


def _is_browser_navigation(request: Request) -> bool:
    """True for top-level navigations (so SPA deep links load unauthenticated).

    ``Sec-Fetch-Mode: navigate`` is sent by browsers for document navigations
    but never for ``fetch``/``XHR``/``EventSource``/media subresource loads,
    which is exactly the distinction we want: serve the shell, gate the data.
    """
    return request.headers.get("sec-fetch-mode", "").lower() == "navigate"


class SecurityMiddleware:
    """Pure-ASGI middleware enforcing host, origin, and token policy.

    Implemented as raw ASGI (not ``BaseHTTPMiddleware``) so it never buffers
    request/response bodies — important for the SSE generation-status streams.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request = Request(scope)
        method = request.method.upper()
        host_header = request.headers.get("host", "")

        # 1) Host allowlist (anti DNS-rebinding) — always on.
        if not _host_is_allowed(host_header):
            await self._reject(scope, receive, send, 421, "Misdirected host")
            return

        # 2) Origin/CSRF check on unsafe methods — always on. Preflight
        #    (OPTIONS) is handled by CORS and never state-changing.
        if method in _UNSAFE_METHODS:
            origin = request.headers.get("origin", "")
            if not _origin_is_allowed(origin, host_header):
                await self._reject(scope, receive, send, 403, "Cross-origin request blocked")
                return

        # 3) Bearer-token auth — required on a non-loopback bind, when forced
        #    via env, or whenever the caller is a real remote IP.
        auth_required = config.is_auth_required() or _client_is_remote(request)
        if (
            auth_required
            and method != "OPTIONS"
            and not (self._public(request) or _token_ok(request))
        ):
            await self._reject(scope, receive, send, 401, "Missing or invalid API token")
            return

        await self.app(scope, receive, send)

    @staticmethod
    def _public(request: Request) -> bool:
        if request.method.upper() == "GET" and _is_browser_navigation(request):
            return True
        return _is_public_path(request.url.path)

    @staticmethod
    async def _reject(
        scope: Scope, receive: Receive, send: Send, status: int, detail: str
    ) -> None:
        response = JSONResponse({"detail": detail}, status_code=status)
        await response(scope, receive, send)
