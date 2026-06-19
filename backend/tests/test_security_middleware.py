"""Tests for SecurityMiddleware: host allowlist, CSRF/origin, token auth.

Exercises the *real* ``backend.security.SecurityMiddleware`` against a minimal
app so it runs without the heavy ML deps (like test_cors.py).

Usage:
    pip install httpx pytest fastapi starlette
    python -m pytest backend/tests/test_security_middleware.py -v
"""

import os

import pytest

pytest.importorskip("fastapi")
from fastapi import FastAPI
from starlette.testclient import TestClient

from backend import config, security

TOKEN = "test-token-abc123"


def _build_app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(security.SecurityMiddleware)

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.get("/data")
    async def data():
        return {"ok": True}

    @app.post("/data")
    async def post_data():
        return {"ok": True}

    return app


@pytest.fixture(autouse=True)
def reset_auth():
    """Force a known token and reset auth state around each test."""
    os.environ["VOICEBOX_AUTH_TOKEN"] = TOKEN
    security._cached_token = None
    yield
    os.environ.pop("VOICEBOX_AUTH_TOKEN", None)
    security._cached_token = None
    config.set_bind_host("127.0.0.1")  # back to loopback default


# Bind Host to a loopback IP so the host allowlist passes by default.
def _client() -> TestClient:
    return TestClient(_build_app(), base_url="http://127.0.0.1:17493")


# ── Host allowlist (anti DNS-rebinding) ──────────────────────────────────


def test_rebinding_host_rejected():
    config.set_bind_host("127.0.0.1")
    client = TestClient(_build_app(), base_url="http://evil.attacker.com")
    assert client.get("/health").status_code == 421


def test_ip_literal_host_allowed():
    config.set_bind_host("127.0.0.1")
    assert _client().get("/health").status_code == 200


# ── CSRF / Origin check on unsafe methods (always on) ────────────────────


def test_cross_origin_post_blocked():
    config.set_bind_host("127.0.0.1")
    resp = _client().post("/data", headers={"Origin": "http://evil.example"})
    assert resp.status_code == 403


def test_same_origin_post_allowed():
    config.set_bind_host("127.0.0.1")
    resp = _client().post("/data", headers={"Origin": "http://127.0.0.1:17493"})
    assert resp.status_code == 200


def test_allowlisted_tauri_origin_post_allowed():
    config.set_bind_host("127.0.0.1")
    resp = _client().post("/data", headers={"Origin": "tauri://localhost"})
    assert resp.status_code == 200


def test_no_origin_post_allowed_on_loopback():
    # curl / MCP / shell clients send no Origin — must not be treated as CSRF.
    config.set_bind_host("127.0.0.1")
    assert _client().post("/data").status_code == 200


# ── Token auth (required only when bound off-loopback / forced) ───────────


def test_loopback_no_token_required():
    config.set_bind_host("127.0.0.1")
    assert _client().get("/data").status_code == 200


def test_remote_requires_token():
    config.set_bind_host("0.0.0.0")
    client = TestClient(_build_app(), base_url="http://10.0.0.5:17493")
    # Allow the bind host through the host allowlist for this test.
    os.environ["VOICEBOX_ALLOWED_HOSTS"] = "10.0.0.5"
    try:
        assert client.get("/data").status_code == 401
        assert client.get("/data", headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 200
        assert client.get(f"/data?token={TOKEN}").status_code == 200
        # Health stays public so probes work.
        assert client.get("/health").status_code == 200
        # SPA navigations load the shell unauthenticated.
        assert client.get("/data", headers={"Sec-Fetch-Mode": "navigate"}).status_code == 200
    finally:
        os.environ.pop("VOICEBOX_ALLOWED_HOSTS", None)


def test_forced_auth_on_loopback():
    os.environ["VOICEBOX_REQUIRE_AUTH"] = "1"
    try:
        config.set_bind_host("127.0.0.1")
        assert _client().get("/data").status_code == 401
        assert _client().get(f"/data?token={TOKEN}").status_code == 200
    finally:
        os.environ.pop("VOICEBOX_REQUIRE_AUTH", None)
