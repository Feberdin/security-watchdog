"""
Purpose: Guard the browser security headers (CSP with per-request nonce, nosniff, framing, referrer)
of the dashboard and all other responses.
Input/Output: Uses the real FastAPI app from `app.main` (no startup events, so no DB access) and a
tiny app with the header middleware for JSON responses; asserts on headers and rendered HTML.
Important invariants: The dashboard must never allow inline scripts without the request nonce, and
the template must not contain inline handlers/styles that a strict CSP would silently break.
Debugging: If the dashboard is blank in the browser, check the console for CSP violations and compare
the `nonce` attribute of every `<script>` with the `Content-Security-Policy` header.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse
from fastapi.testclient import TestClient

from app.core.security_headers import install_security_headers
from app.main import app as main_app

TEMPLATE = Path(__file__).resolve().parent.parent / "app" / "templates" / "dashboard.html"
NONCE_RE = re.compile(r"script-src 'nonce-([A-Za-z0-9_\-]+)'")


def _csp_directives(header: str) -> dict[str, str]:
    directives: dict[str, str] = {}
    for part in header.split(";"):
        part = part.strip()
        if not part:
            continue
        name, _, value = part.partition(" ")
        directives[name] = value.strip()
    return directives


def _dashboard() -> tuple[str, str]:
    response = TestClient(main_app).get("/")
    assert response.status_code == 200
    return response.headers.get("content-security-policy", ""), response.text


def test_dashboard_csp_uses_nonce_without_unsafe_inline() -> None:
    csp, _ = _dashboard()
    assert NONCE_RE.search(csp), csp
    assert "unsafe-inline" not in csp
    assert "unsafe-eval" not in csp
    assert "strict-dynamic" not in csp


def test_every_script_tag_carries_the_header_nonce() -> None:
    csp, html = _dashboard()
    match = NONCE_RE.search(csp)
    assert match, csp
    nonce = match.group(1)
    script_tags = re.findall(r"<script\b[^>]*>", html, flags=re.IGNORECASE)
    assert script_tags, "dashboard has no script tag"
    for tag in script_tags:
        assert f'nonce="{nonce}"' in tag, tag


def test_nonce_is_fresh_per_request_and_long_enough() -> None:
    first = NONCE_RE.search(_dashboard()[0])
    second = NONCE_RE.search(_dashboard()[0])
    assert first and second
    assert first.group(1) != second.group(1)
    assert len(first.group(1)) >= 22


def test_csp_locks_down_sources_framing_and_base() -> None:
    directives = _csp_directives(_dashboard()[0])
    assert directives.get("default-src") == "'none'"
    assert directives.get("object-src") == "'none'"
    assert directives.get("base-uri") == "'none'"
    assert directives.get("frame-ancestors") == "'none'"
    assert directives.get("connect-src") == "'self'"
    assert directives.get("img-src") == "'self'"
    assert directives.get("style-src") == "'self'"
    assert directives.get("form-action") == "'self'"


def test_hardening_headers_on_dashboard_static_and_json() -> None:
    json_app = FastAPI()
    install_security_headers(json_app)

    @json_app.get("/ping")
    def ping() -> dict[str, str]:
        return {"status": "ok"}

    responses = [
        TestClient(main_app).get("/"),
        TestClient(main_app).get("/static/styles.css"),
        TestClient(json_app).get("/ping"),
    ]
    for response in responses:
        assert response.status_code == 200
        assert response.headers.get("x-content-type-options") == "nosniff"
        assert response.headers.get("referrer-policy") == "no-referrer"
        assert response.headers.get("x-frame-options") == "DENY"
        assert "frame-ancestors 'none'" in response.headers.get("content-security-policy", "")


def test_nonce_is_not_taken_from_request_input() -> None:
    attacker = "attackerchosennonce1234567890"
    response = TestClient(main_app).get(
        f"/?nonce={attacker}&csp_nonce={attacker}",
        headers={"X-Csp-Nonce": attacker, "Cookie": f"csp_nonce={attacker}"},
    )
    assert response.status_code == 200
    assert attacker not in response.headers.get("content-security-policy", "")
    assert attacker not in response.text


def test_template_has_no_inline_handlers_styles_or_unnonced_scripts() -> None:
    template = TEMPLATE.read_text(encoding="utf-8")
    assert not re.search(r"\son[a-z]+\s*=", template, flags=re.IGNORECASE)
    assert not re.search(r"\sstyle\s*=", template, flags=re.IGNORECASE)
    assert "<style" not in template.lower()
    assert "javascript:" not in template.lower()
    for tag in re.findall(r"<script\b[^>]*>", template, flags=re.IGNORECASE):
        assert "nonce=" in tag, tag


def test_route_level_csp_is_not_overwritten() -> None:
    custom_app = FastAPI()
    install_security_headers(custom_app)

    @custom_app.get("/custom")
    def custom() -> PlainTextResponse:
        return PlainTextResponse("x", headers={"Content-Security-Policy": "sandbox"})

    response = TestClient(custom_app).get("/custom")
    assert response.headers.get("content-security-policy") == "sandbox"
    assert response.headers.get("x-content-type-options") == "nosniff"


def _assert_hardened(response) -> None:
    assert response.headers.get("x-content-type-options") == "nosniff", response.status_code
    assert response.headers.get("referrer-policy") == "no-referrer", response.status_code
    assert response.headers.get("x-frame-options") == "DENY", response.status_code
    csp = response.headers.get("content-security-policy", "")
    assert "default-src 'none'" in csp, response.status_code
    assert "frame-ancestors 'none'" in csp, response.status_code
    assert "unsafe-inline" not in csp


def test_error_responses_of_real_app_are_hardened() -> None:
    client = TestClient(main_app)
    not_found = client.get("/does-not-exist")
    assert not_found.status_code == 404
    _assert_hardened(not_found)
    static_missing = client.get("/static/missing.css")
    assert static_missing.status_code == 404
    _assert_hardened(static_missing)
    wrong_method = client.delete("/")
    assert wrong_method.status_code == 405
    _assert_hardened(wrong_method)


def test_http_exception_and_unhandled_error_are_hardened() -> None:
    error_app = FastAPI()
    install_security_headers(error_app)

    @error_app.get("/denied")
    def denied() -> None:
        raise HTTPException(status_code=401, detail="no")

    @error_app.get("/boom")
    def boom() -> None:
        raise RuntimeError("internal detail must not leak")

    client = TestClient(error_app, raise_server_exceptions=False)
    denied_response = client.get("/denied")
    assert denied_response.status_code == 401
    _assert_hardened(denied_response)
    boom_response = client.get("/boom")
    assert boom_response.status_code == 500
    _assert_hardened(boom_response)
    assert "internal detail" not in boom_response.text


def test_unhandled_error_is_still_reraised_for_server_logging() -> None:
    error_app = FastAPI()
    install_security_headers(error_app)

    @error_app.get("/boom")
    def boom() -> None:
        raise RuntimeError("still raised")

    with pytest.raises(RuntimeError, match="still raised"):
        TestClient(error_app).get("/boom")
