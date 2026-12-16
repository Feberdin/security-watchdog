"""
Purpose: Verify server-side alert filters, keyset paging, single-alert lookup, and metadata masking.
Input/Output: Seeds an in-memory database and calls the alert routes through `TestClient`.
Important invariants: Without query parameters `/alerts` must behave exactly like before (100 newest),
filters must reject unknown values with 422, and secret-like metadata keys must never leave unmasked.
Debugging: If a paging test fails, print the ordered ids and compare them with the keyset columns.
"""

from __future__ import annotations

from collections.abc import Generator
from datetime import UTC, datetime, timedelta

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
from app.models.entities import Alert, Repository

READ_TEST_CREDENTIAL = "read-fixture-" + "alerts-filter"


def _authorized(app: FastAPI) -> TestClient:
    """Return a client that sends the read credential every API route requires."""

    app.dependency_overrides[get_settings] = lambda: Settings(read_api_token=READ_TEST_CREDENTIAL)
    return TestClient(app, headers={"Authorization": f"Bearer {READ_TEST_CREDENTIAL}"})


def _client_with_alerts(alert_count: int = 0) -> tuple[TestClient, dict[str, int]]:
    engine = create_engine(
        "sqlite://",
        future=True,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, future=True)
    now = datetime.now(UTC)
    ids: dict[str, int] = {}
    with factory() as session:
        repo_a = Repository(
            source_type="github", owner="Feberdin", name="alpha", full_name="Feberdin/alpha", local_path="/tmp/a"
        )
        repo_b = Repository(
            source_type="github", owner="Feberdin", name="beta", full_name="Feberdin/beta", local_path="/tmp/b"
        )
        session.add_all([repo_a, repo_b])
        session.flush()
        ids["repo_a"] = repo_a.id
        ids["repo_b"] = repo_b.id
        secret_alert = Alert(
            repository_id=repo_b.id,
            title="Secret finding",
            description="redacted",
            severity="critical",
            risk_score=99.0,
            fingerprint="s" * 64,
            status="open",
            source_type="secret",
            metadata_json={
                "rule_id": "github_token",
                "token": "fixture-token-value-1",
                "nested": {"secret": "xyz12345"},
            },
            created_at=now - timedelta(days=400),
            updated_at=now - timedelta(days=400),
        )
        session.add(secret_alert)
        session.add(
            Alert(
                repository_id=repo_b.id,
                title="Resolved finding",
                description="old",
                severity="high",
                risk_score=50.0,
                fingerprint="r" * 64,
                status="resolved",
                source_type="dependency",
                metadata_json={},
                created_at=now - timedelta(days=300),
                updated_at=now - timedelta(days=300),
            )
        )
        for index in range(alert_count):
            session.add(
                Alert(
                    repository_id=repo_a.id,
                    title=f"Container finding {index}",
                    description="noise",
                    severity="medium",
                    risk_score=10.0,
                    fingerprint=f"{index:064d}",
                    status="open",
                    source_type="unraid_container",
                    metadata_json={"package_name": f"pkg{index}"},
                    created_at=now - timedelta(minutes=index),
                    updated_at=now - timedelta(minutes=index),
                )
            )
        session.commit()
        ids["secret"] = secret_alert.id

    def override_db_session() -> Generator[Session, None, None]:
        session = factory()
        try:
            yield session
        finally:
            session.close()

    app = FastAPI()
    app.include_router(api_router)
    app.dependency_overrides[get_db_session] = override_db_session
    return _authorized(app), ids


def test_alerts_without_parameters_keep_the_newest_hundred() -> None:
    client, _ids = _client_with_alerts(150)
    payload = client.get("/alerts").json()
    assert len(payload) == 100
    assert payload[0]["title"] == "Container finding 0"
    assert all(item["source_type"] == "unraid_container" for item in payload)


def test_alerts_filter_by_repository_full_name_reaches_old_secret_alert() -> None:
    client, ids = _client_with_alerts(150)
    response = client.get("/alerts", params={"repository_full_name": "Feberdin/beta", "status": "open"})
    assert response.status_code == 200
    assert [item["id"] for item in response.json()] == [ids["secret"]]


def test_alerts_filter_by_repository_id_severity_and_source_type() -> None:
    client, ids = _client_with_alerts(5)
    response = client.get(
        "/alerts",
        params={"repository_id": ids["repo_b"], "severity": "critical", "source_type": "secret"},
    )
    assert response.status_code == 200
    assert [item["id"] for item in response.json()] == [ids["secret"]]
    assert client.get("/alerts", params={"repository_id": ids["repo_a"], "source_type": "secret"}).json() == []


def test_alerts_unknown_repository_returns_empty_list() -> None:
    client, _ids = _client_with_alerts(3)
    response = client.get("/alerts", params={"repository_full_name": "Feberdin/does-not-exist"})
    assert response.status_code == 200
    assert response.json() == []


def test_alerts_keyset_paging_covers_every_row_once() -> None:
    client, _ids = _client_with_alerts(23)
    seen: list[int] = []
    before_id: int | None = None
    for _ in range(10):
        params: dict[str, object] = {"limit": 10}
        if before_id is not None:
            params["before_id"] = before_id
        page = client.get("/alerts", params=params).json()
        seen.extend(item["id"] for item in page)
        if len(page) < 10:
            break
        before_id = page[-1]["id"]
    assert len(seen) == 25
    assert len(set(seen)) == 25


def test_alerts_limit_allows_up_to_five_hundred() -> None:
    client, _ids = _client_with_alerts(520)
    assert len(client.get("/alerts", params={"limit": 500}).json()) == 500


def test_alerts_unknown_before_id_returns_empty_list() -> None:
    client, _ids = _client_with_alerts(3)
    response = client.get("/alerts", params={"before_id": 999_999})
    assert response.status_code == 200
    assert response.json() == []


@pytest.mark.parametrize(
    "params",
    [
        {"limit": 0},
        {"limit": 501},
        {"before_id": -1},
        {"before_id": "abc"},
        {"before_id": 2**31},
        {"severity": "CRITICAL'--"},
        {"severity": "urgent"},
        {"status": "foo"},
        {"source_type": "x' OR 1=1 --"},
        {"source_type": "a" * 101},
        {"repository_full_name": "Feberdin/beta' OR '1'='1"},
        {"repository_full_name": "a" * 256},
        {"repository_id": 0},
    ],
)
def test_alerts_reject_invalid_filters_with_422(params: dict[str, object]) -> None:
    client, _ids = _client_with_alerts(3)
    response = client.get("/alerts", params=params)
    assert response.status_code == 422


def test_alerts_mask_sensitive_metadata_in_list() -> None:
    client, ids = _client_with_alerts(0)
    payload = client.get("/alerts").json()
    secret = next(item for item in payload if item["id"] == ids["secret"])
    assert "fixture-token-value-1" not in str(payload)
    assert "xyz12345" not in str(payload)
    assert secret["metadata_json"]["rule_id"] == "github_token"


def test_get_single_alert_returns_masked_alert() -> None:
    client, ids = _client_with_alerts(150)
    response = client.get(f"/alerts/{ids['secret']}")
    assert response.status_code == 200
    body = response.json()
    assert body["id"] == ids["secret"]
    assert body["source_type"] == "secret"
    assert "fixture-token-value-1" not in response.text
    assert "xyz12345" not in response.text


def test_get_single_alert_unknown_id_is_404_without_details() -> None:
    client, _ids = _client_with_alerts(1)
    response = client.get("/alerts/424242")
    assert response.status_code == 404
    assert "424242" not in response.text


@pytest.mark.parametrize("alert_id", ["0", "-5", "abc", str(2**31)])
def test_get_single_alert_rejects_invalid_ids(alert_id: str) -> None:
    client, _ids = _client_with_alerts(1)
    assert client.get(f"/alerts/{alert_id}").status_code == 422


def test_alerts_mask_common_credential_key_names() -> None:
    client, ids = _client_with_alerts(0)
    # Values are built at runtime so secret scanners do not mistake fixtures for credentials.
    names = ["client_secret", "access_token", "refresh_token", "private_key", "credentials"]
    values = {name: f"fixture-value-{index}-{name[::-1]}" for index, name in enumerate(names)}
    with client.app.dependency_overrides[get_db_session]().__next__() as session:  # type: ignore[attr-defined]
        alert = session.get(Alert, ids["secret"])
        alert.metadata_json = {**alert.metadata_json, **values}
        session.commit()
    response = client.get(f"/alerts/{ids['secret']}")
    assert response.status_code == 200
    for value in values.values():
        assert value not in response.text


def test_system_debug_export_masks_alert_metadata() -> None:
    client, ids = _client_with_alerts(0)
    response = client.get(f"/systems/{ids['repo_b']}/debug-export")
    assert response.status_code == 200
    assert "fixture-token-value-1" not in response.text
    assert "xyz12345" not in response.text
