"""
Purpose: Authenticate machine-to-machine API calls without exposing credential values.
Input/Output: Reads an HTTP Bearer token and either authorizes the request or raises a safe error.
Important invariants: Missing server configuration fails closed; token comparisons are constant-time.
Debugging: A 503 means the server token is not configured, while a 401 means the caller credential
is missing or invalid. Never log or return the credential itself.
"""

from __future__ import annotations

import secrets

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import Settings, get_settings

deployment_gate_bearer = HTTPBearer(auto_error=False)


def require_deployment_gate_token(
    credentials: HTTPAuthorizationCredentials | None = Depends(deployment_gate_bearer),
    settings: Settings = Depends(get_settings),
) -> None:
    """Require the dedicated Deployment Broker credential for security-gate requests."""

    configured_token = settings.deployment_gate_token
    if not configured_token:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "Deployment security gate is not configured. "
                "Set DEPLOYMENT_GATE_TOKEN through the secure Broker secret flow."
            ),
        )

    if (
        credentials is None
        or credentials.scheme.lower() != "bearer"
        or not secrets.compare_digest(credentials.credentials, configured_token)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid deployment security gate credential.",
            headers={"WWW-Authenticate": "Bearer"},
        )


def require_read_token(
    credentials: HTTPAuthorizationCredentials | None = Depends(deployment_gate_bearer),
    settings: Settings = Depends(get_settings),
) -> None:
    """Require any configured credential (read, operator or Broker gate) for API reads.

    Reads expose findings, inventories, debug exports and remediation prompts, so they are denied by
    default. The read credential only unlocks reads; write routes keep `require_write_token` on top.
    Comparisons run constant-time against every configured credential. Without any configured
    credential the request fails closed with 503.
    """

    configured_tokens = [
        token
        for token in (
            settings.read_api_token,
            settings.deployment_gate_token,
            settings.operator_api_token,
        )
        if token
    ]
    if not configured_tokens:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "API reads are not configured. Set READ_API_TOKEN, OPERATOR_API_TOKEN or "
                "DEPLOYMENT_GATE_TOKEN through the secure secret flow."
            ),
        )

    presented = credentials.credentials if credentials is not None else ""
    matched = False
    for token in configured_tokens:
        matched |= secrets.compare_digest(presented.encode("utf-8"), token.encode("utf-8"))
    if credentials is None or credentials.scheme.lower() != "bearer" or not presented or not matched:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid read credential.",
            headers={"WWW-Authenticate": "Bearer"},
        )


def require_write_token(
    credentials: HTTPAuthorizationCredentials | None = Depends(deployment_gate_bearer),
    settings: Settings = Depends(get_settings),
) -> None:
    """Require the Broker gate credential or the operator credential for state-changing requests.

    Both comparisons run constant-time against every configured credential. Without any configured
    credential the request fails closed with 503, so an unconfigured deployment never accepts writes.
    """

    configured_tokens = [
        token for token in (settings.deployment_gate_token, settings.operator_api_token) if token
    ]
    if not configured_tokens:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "Write endpoints are not configured. Set OPERATOR_API_TOKEN or "
                "DEPLOYMENT_GATE_TOKEN through the secure secret flow."
            ),
        )

    presented = credentials.credentials if credentials is not None else ""
    matched = False
    for token in configured_tokens:
        matched |= secrets.compare_digest(presented.encode("utf-8"), token.encode("utf-8"))
    if credentials is None or credentials.scheme.lower() != "bearer" or not presented or not matched:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid write credential.",
            headers={"WWW-Authenticate": "Bearer"},
        )
