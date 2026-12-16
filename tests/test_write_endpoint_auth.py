"""
Purpose: Verify that every state-changing API endpoint requires a Bearer credential.
Input/Output: Calls the write routes through `TestClient` with an in-memory database and fixed settings.
Important invariants: Missing server configuration fails closed (503), missing or wrong credentials are
rejected (401) before any state changes, and credential values never appear in responses. Exception:
FastAPI parses a malformed JSON body before dependencies run, so such requests get 422 - still without
any state change.
Debugging: If a route returns 422 instead of 401, the auth dependency runs after body validation; move
it into the route decorator's `dependencies`.
"""

from __future__ import annotations

from collections.abc import Generator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

import app.models.entities  # noqa: F401
from app.api.routes import router as api_router
from app.core.config import Settings, get_settings
from app.db.base import Base
from app.db.session import get_db_session

GATE_VALUE = "gate-fixture-" + "a1b2c3d4e5f6"
OPERATOR_VALUE = "operator-fixture-" + "f6e5d4c3b2a1"

WRITE_CALLS: list[tuple[str, str, dict | None]] = [
    ("POST", "/scan", {"include_archived": False, "force": False}),
    ("POST", "/scan-jobs/1/cancel", None),
    ("POST", "/scan-jobs/1/pause", None),
    ("POST", "/scan-jobs/1/resume", None),
    ("PATCH", "/repositories/1/scan-settings", {"scan_enabled": False}),
    ("PATCH", "/repositories/scan-settings/bulk", {"repository_ids": [1], "scan_enabled": False}),
    (
        "POST",
        "/automation/pre-deploy-scan",
        {
            "stack_name": "demo",
            "repository_full_name": "Feberdin/demo",
            "commit_sha": "a" * 40,
            "compose_file": "docker-compose.yml",
        },
    ),
]


def _client(settings: Settings) -> TestClient:
    engine = create_engine(
        "sqlite://",
        future=True,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, future=True)

    def override_db_session() -> Generator[Session, None, None]:
        session = factory()
        try:
            yield session
        finally:
            session.close()

    app = FastAPI()
    app.include_router(api_router)
    app.dependency_overrides[get_db_session] = override_db_session
    app.dependency_overrides[get_settings] = lambda: settings
    return TestClient(app)


def _call(client: TestClient, method: str, path: str, body: dict | None, token: str | None, scheme: str = "Bearer"):
    headers = {"Authorization": f"{scheme} {token}"} if token is not None else {}
    return client.request(method, path, json=body, headers=headers)


@pytest.mark.parametrize(("method", "path", "body"), WRITE_CALLS)
def test_write_endpoint_rejects_missing_credential(method: str, path: str, body: dict | None) -> None:
    client = _client(Settings(deployment_gate_token=GATE_VALUE, operator_api_token=OPERATOR_VALUE))
    response = _call(client, method, path, body, None)
    assert response.status_code == 401
    assert response.headers.get("WWW-Authenticate") == "Bearer"


@pytest.mark.parametrize(("method", "path", "body"), WRITE_CALLS)
def test_write_endpoint_rejects_wrong_credential_without_echo(method: str, path: str, body: dict | None) -> None:
    client = _client(Settings(deployment_gate_token=GATE_VALUE, operator_api_token=OPERATOR_VALUE))
    response = _call(client, method, path, body, "wrong-" + "value-123456")
    assert response.status_code == 401
    assert GATE_VALUE not in response.text
    assert OPERATOR_VALUE not in response.text
    assert "wrong-value" not in response.text


@pytest.mark.parametrize(("method", "path", "body"), WRITE_CALLS)
def test_write_endpoint_rejects_non_bearer_scheme(method: str, path: str, body: dict | None) -> None:
    client = _client(Settings(deployment_gate_token=GATE_VALUE, operator_api_token=OPERATOR_VALUE))
    assert _call(client, method, path, body, OPERATOR_VALUE, scheme="Basic").status_code == 401


@pytest.mark.parametrize(("method", "path", "body"), WRITE_CALLS)
def test_write_endpoint_fails_closed_without_configured_credentials(
    method: str, path: str, body: dict | None
) -> None:
    client = _client(Settings(deployment_gate_token="", operator_api_token=""))
    assert _call(client, method, path, body, None).status_code == 503
    assert _call(client, method, path, body, "").status_code in {401, 503}


@pytest.mark.parametrize(("method", "path", "body"), WRITE_CALLS)
@pytest.mark.parametrize("token_kind", ["gate", "operator"])
def test_write_endpoint_accepts_gate_or_operator_credential(
    method: str, path: str, body: dict | None, token_kind: str
) -> None:
    client = _client(Settings(deployment_gate_token=GATE_VALUE, operator_api_token=OPERATOR_VALUE))
    token = GATE_VALUE if token_kind == "gate" else OPERATOR_VALUE
    response = _call(client, method, path, body, token)
    assert response.status_code not in {401, 403, 503}


def test_operator_credential_works_when_only_operator_is_configured() -> None:
    client = _client(Settings(deployment_gate_token="", operator_api_token=OPERATOR_VALUE))
    response = _call(client, "POST", "/scan-jobs/1/cancel", None, OPERATOR_VALUE)
    assert response.status_code not in {401, 503}
    assert _call(client, "POST", "/scan-jobs/1/cancel", None, GATE_VALUE).status_code == 401


def test_read_endpoints_require_a_credential() -> None:
    """Reads are denied by default since the read-auth change; see test_read_endpoint_auth.py."""

    client = _client(Settings(deployment_gate_token=GATE_VALUE, operator_api_token=OPERATOR_VALUE))
    assert client.get("/alerts").status_code == 401
    assert _call(client, "GET", "/alerts", None, OPERATOR_VALUE).status_code == 200


def test_dashboard_keeps_write_credential_in_session_storage_only() -> None:
    from pathlib import Path

    template = Path("app/templates/dashboard.html").read_text(encoding="utf-8")
    assert "sessionStorage.setItem(API_CREDENTIAL_KEY" in template
    assert "localStorage" not in template


@pytest.mark.parametrize(
    "path",
    ["/scan", "/repositories/1/scan-settings", "/repositories/scan-settings/bulk", "/automation/pre-deploy-scan"],
)
def test_malformed_json_without_credential_never_succeeds(path: str) -> None:
    client = _client(Settings(deployment_gate_token=GATE_VALUE, operator_api_token=OPERATOR_VALUE))
    method = "POST" if path in {"/scan", "/automation/pre-deploy-scan"} else "PATCH"
    response = client.request(method, path, content=b"{bad", headers={"content-type": "application/json"})
    assert response.status_code in {401, 422}
    assert _call(client, "GET", "/scan-jobs/latest", None, OPERATOR_VALUE).status_code in {200, 404}
    assert _call(client, "GET", "/repositories", None, OPERATOR_VALUE).json() == []
