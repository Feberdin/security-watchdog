"""
Purpose: Add browser security headers to every response: a strict Content-Security-Policy with a
per-request script nonce, nosniff, no-referrer and anti-framing headers.
Input/Output: `install_security_headers(app)` registers an HTTP middleware; `get_csp_nonce(request)`
returns the nonce the dashboard template must put on its `<script>` tags.
Important invariants: The nonce comes only from `secrets` (128 bit) and is never derived from request
data. A route that sets its own Content-Security-Policy keeps it; the other headers are only added
when missing. No `unsafe-inline`/`unsafe-eval` is ever allowed for scripts.
Debugging: A blank dashboard usually means a CSP violation; open the browser console and compare the
script nonce with the response header. New external assets need an explicit directive change here.
"""

from __future__ import annotations

import secrets
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request
from starlette.responses import PlainTextResponse, Response

_NONCE_STATE_KEY = "csp_nonce"


def get_csp_nonce(request: Request) -> str:
    """Return the request-scoped CSP nonce, creating it once per request."""

    nonce = getattr(request.state, _NONCE_STATE_KEY, None)
    if not isinstance(nonce, str) or not nonce:
        nonce = secrets.token_urlsafe(16)
        setattr(request.state, _NONCE_STATE_KEY, nonce)
    return nonce


def build_content_security_policy(nonce: str) -> str:
    """Build the CSP for the dashboard origin: same-origin data, nonce-gated scripts only."""

    return "; ".join(
        (
            "default-src 'none'",
            f"script-src 'nonce-{nonce}'",
            "style-src 'self'",
            "img-src 'self'",
            "connect-src 'self'",
            "font-src 'self'",
            "manifest-src 'self'",
            "form-action 'self'",
            "base-uri 'none'",
            "object-src 'none'",
            "frame-ancestors 'none'",
        )
    )


def _apply_headers(response: Response, nonce: str) -> Response:
    headers = response.headers
    if "content-security-policy" not in headers:
        headers["Content-Security-Policy"] = build_content_security_policy(nonce)
    headers.setdefault("X-Content-Type-Options", "nosniff")
    headers.setdefault("Referrer-Policy", "no-referrer")
    headers.setdefault("X-Frame-Options", "DENY")
    return response


def install_security_headers(app: FastAPI) -> None:
    """Register the security header middleware and a hardened 500 handler on the application.

    Starlette sends responses for unhandled exceptions from ServerErrorMiddleware, which sits outside
    every user middleware. The `Exception` handler below runs there, so the generic 500 response also
    carries the headers; the exception is still re-raised by Starlette and logged by the server.
    """

    @app.exception_handler(Exception)
    async def _hardened_server_error(request: Request, exc: Exception) -> Response:
        return _apply_headers(
            PlainTextResponse("Internal Server Error", status_code=500), get_csp_nonce(request)
        )

    @app.middleware("http")
    async def _security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        nonce = get_csp_nonce(request)
        response = await call_next(request)
        return _apply_headers(response, nonce)
