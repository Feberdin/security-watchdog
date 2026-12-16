"""
Purpose: Verify that every API read endpoint requires a Bearer credential (deny by default).
Input/Output: Calls the API router through `TestClient` with an in-memory database and fixed settings.
Important invariants: Only the explicit allowlist (`/health`) stays anonymous. Missing server
configuration fails closed (503), missing or wrong credentials are rejected (401), the read credential
never grants write access, and credential values never appear in responses. A route inventory test
fails as soon as a new API route is added without the read dependency.
Debugging: If the inventory test fails, the listed route is reachable without a credential; register
it on `protected_router` in `app/api/routes.py` (only `/health` belongs on `public_router`).
"""

from __future__ import annotations

import re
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

READ_VALUE = "read-fixture-" + "0a1b2c3d4e5f"
GATE_VALUE = "gate-fixture-" + "a1b2c3d4e5f6"
OPERATOR_VALUE = "operator-fixture-" + "f6e5d4c3b2a1"

PUBLIC_PATHS = {"/health"}

READ_PATHS: list[str] = [
    "/scan-jobs/latest",
    "/scan-jobs/1",
    "/reports",
    "/reports/sarif",
    "/alerts",
    "/alerts/1",
    "/dependencies",
    "/threats",
    "/repositories",
    "/systems",
    "/automation/high-risk-updates",
    "/automation/high-risk-updates/codex-prompt",
    "/automation/grouped-remediation/codex-prompt",
    "/automation/daily-security-check",
    "/automation/deployment-security-gate/status",
    "/diagnostics/export",
    "/diagnostics/alerts",
    "/systems/1/codex-remediation",
    "/systems/1/debug-export",
]


def _all_settings(**overrides: str) -> Settings:
    values = {
        "read_api_token": READ_VALUE,
        "deployment_gate_token": GATE_VALUE,
        "operator_api_token": OPERATOR_VALUE,
    }
    values.update(overrides)
    return Settings(**values)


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
    return TestClient(app, raise_server_exceptions=False)


def _get(client: TestClient, path: str, token: str | None, scheme: str = "Bearer"):
    headers = {"Authorization": f"{scheme} {token}"} if token is not None else {}
    return client.get(path, headers=headers)


@pytest.mark.parametrize("path", READ_PATHS)
def test_read_route_without_credential_is_rejected(path: str) -> None:
    response = _get(_client(_all_settings()), path, None)
    assert response.status_code == 401
    assert response.headers.get("WWW-Authenticate") == "Bearer"


@pytest.mark.parametrize("path", READ_PATHS)
def test_read_route_with_wrong_credential_is_rejected(path: str) -> None:
    response = _get(_client(_all_settings()), path, "wrong-" + "value")
    assert response.status_code == 401


@pytest.mark.parametrize("scheme", ["Basic", "Token"])
def test_read_route_with_non_bearer_scheme_is_rejected(scheme: str) -> None:
    response = _get(_client(_all_settings()), "/alerts", READ_VALUE, scheme=scheme)
    assert response.status_code == 401


@pytest.mark.parametrize("token", [READ_VALUE, GATE_VALUE, OPERATOR_VALUE])
@pytest.mark.parametrize("path", ["/alerts", "/repositories", "/reports", "/scan-jobs/latest"])
def test_each_configured_credential_grants_read_access(token: str, path: str) -> None:
    response = _get(_client(_all_settings()), path, token)
    assert response.status_code == 200, response.text


def test_read_credential_alone_is_enough_when_other_tokens_are_empty() -> None:
    client = _client(_all_settings(deployment_gate_token="", operator_api_token=""))
    assert _get(client, "/alerts", READ_VALUE).status_code == 200
    assert _get(client, "/alerts", None).status_code == 401


def test_operator_credential_reads_without_read_token_configured() -> None:
    """Existing deployments without READ_API_TOKEN keep working with the operator credential."""

    client = _client(_all_settings(read_api_token=""))
    assert _get(client, "/alerts", OPERATOR_VALUE).status_code == 200
    assert _get(client, "/alerts", GATE_VALUE).status_code == 200
    assert _get(client, "/alerts", READ_VALUE).status_code == 401


def test_read_routes_fail_closed_without_any_configured_credential() -> None:
    client = _client(Settings(read_api_token="", deployment_gate_token="", operator_api_token=""))
    for path in ("/alerts", "/diagnostics/export", "/automation/deployment-security-gate/status"):
        response = _get(client, path, "anything")
        assert response.status_code == 503, path


def test_health_stays_anonymous() -> None:
    response = _get(_client(_all_settings()), "/health", None)
    assert response.status_code == 200
    assert response.json()["status"] in {"ok", "degraded"}


def test_health_stays_anonymous_even_without_configuration() -> None:
    client = _client(Settings(read_api_token="", deployment_gate_token="", operator_api_token=""))
    assert _get(client, "/health", None).status_code == 200


def test_read_credential_never_grants_write_access() -> None:
    client = _client(_all_settings())
    response = client.post(
        "/scan",
        json={"include_archived": False, "force": False},
        headers={"Authorization": f"Bearer {READ_VALUE}"},
    )
    assert response.status_code == 401
    response = client.patch(
        "/repositories/1/scan-settings",
        json={"scan_enabled": False},
        headers={"Authorization": f"Bearer {READ_VALUE}"},
    )
    assert response.status_code == 401


def test_credential_values_never_leak_into_rejections() -> None:
    client = _client(_all_settings())
    for token in (None, "wrong-" + "value", READ_VALUE + "x"):
        body = _get(client, "/alerts", token).text
        for secret_value in (READ_VALUE, GATE_VALUE, OPERATOR_VALUE):
            assert secret_value not in body


def test_route_inventory_every_api_route_requires_credential() -> None:
    """Deny by default: any API operation reachable without a credential turns this test red.

    The inventory comes from the OpenAPI schema of a real app, so it covers every route and method,
    including routes added later, without relying on router internals.
    """

    client = _client(_all_settings())
    schema = client.app.openapi()
    paths = schema["paths"]
    assert PUBLIC_PATHS <= set(paths)
    reachable_anonymously: list[str] = []
    operation_count = 0
    for template, operations in paths.items():
        concrete = re.sub(r"\{[^}]+\}", "1", template)
        for method in operations:
            operation_count += 1
            status_code = client.request(method.upper(), concrete).status_code
            if template in PUBLIC_PATHS:
                assert status_code == 200, template
                continue
            if status_code != 401:
                reachable_anonymously.append(f"{method.upper()} {template} -> {status_code}")
    assert reachable_anonymously == []
    assert operation_count >= len(READ_PATHS) + len(PUBLIC_PATHS)
    concrete_paths = {re.sub(r"\{[^}]+\}", "1", template) for template in paths}
    assert set(READ_PATHS) <= concrete_paths


APP_ANONYMOUS_PATHS = {"/health", "/"}
APP_ANONYMOUS_MOUNTS = {"/static"}


def _flatten_routes(routes):
    """Yield leaf routes, descending into included routers (FastAPI includes routers lazily)."""

    for route in routes:
        included = getattr(route, "original_router", None)
        if included is not None:
            yield from _flatten_routes(included.routes)
        else:
            yield route


def test_real_app_inventory_has_no_anonymous_route_besides_allowlist() -> None:
    """Covers the real app: dashboard router, mounts and routes hidden from the OpenAPI schema."""

    from starlette.routing import Mount

    import app.main as main_module

    real_app = main_module.app
    engine = create_engine(
        "sqlite://", future=True, connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, future=True)

    def override_db_session() -> Generator[Session, None, None]:
        session = factory()
        try:
            yield session
        finally:
            session.close()

    real_app.dependency_overrides[get_db_session] = override_db_session
    real_app.dependency_overrides[get_settings] = lambda: _all_settings()
    try:
        # No context manager: startup (database init, scheduler) must not run in this test.
        client = TestClient(real_app, raise_server_exceptions=False)
        leaves = list(_flatten_routes(real_app.router.routes))
        reachable_anonymously: list[str] = []
        checked = 0
        for route in leaves:
            path = getattr(route, "path", "")
            if isinstance(route, Mount):
                assert path in APP_ANONYMOUS_MOUNTS, f"unexpected mount {path}"
                continue
            concrete = re.sub(r"\{[^}]+\}", "1", path)
            for method in sorted(getattr(route, "methods", None) or []):
                if method == "HEAD":
                    continue
                checked += 1
                status_code = client.request(method, concrete).status_code
                if path in APP_ANONYMOUS_PATHS:
                    continue
                if status_code != 401:
                    reachable_anonymously.append(f"{method} {path} -> {status_code}")
        assert reachable_anonymously == []
        assert checked >= len(READ_PATHS) + len(APP_ANONYMOUS_PATHS)
        for docs_path in ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"):
            assert client.get(docs_path).status_code == 404, docs_path
    finally:
        real_app.dependency_overrides.clear()
