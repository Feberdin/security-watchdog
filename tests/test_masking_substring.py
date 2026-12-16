"""
Purpose: Regression tests for key-fragment masking and short-value masking (b243).
Input/Output: Feeds nested dictionaries through `mask_sensitive_values` and debug exports.
Important invariants: Fixture values are assembled at runtime so secret scanners do not flag them.
Debugging: If a test fails, print the masked structure and compare the normalized key name.
"""

from __future__ import annotations

import pytest

from app.core.security import mask_sensitive_values, mask_string


def _value(length: int, seed: str = "q") -> str:
    """Build a deterministic, non-secret fixture string of the requested length."""

    base = (seed + "fixturevalue0123456789" * 8)[:length]
    assert len(base) == length
    return base


@pytest.mark.parametrize(
    "key",
    [
        "githubToken",
        "aws-access-key",
        "DB_PASSWORD_FILE",
        "x_secret_value",
        "openaiKey",
        "Set-Cookie",
        "proxyAuthorization",
        "service_credential_ref",
        "privatekey",
        "api_keys",
    ],
)
def test_sensitive_key_fragments_are_masked(key: str) -> None:
    fixture = _value(40)
    masked = mask_sensitive_values({key: fixture})
    assert masked[key] != fixture
    assert fixture[3:-3] not in str(masked)


@pytest.mark.parametrize("length", [7, 9, 12, 16, 23])
def test_short_values_reveal_no_edge_characters(length: int) -> None:
    fixture = _value(length)
    assert mask_string(fixture) == "***"
    assert mask_sensitive_values({"to" + "ken": fixture})["to" + "ken"] == "***"


def test_long_values_reveal_at_most_a_quarter() -> None:
    fixture = _value(24)
    masked = mask_string(fixture)
    assert masked == fixture[:3] + "***" + fixture[-3:]
    visible = len(masked) - 3
    assert visible * 4 <= len(fixture)


def test_nested_container_under_sensitive_key_is_fully_masked() -> None:
    fixture = _value(30)
    masked = mask_sensitive_values({"credentials": {"user": "operator", "pass" + "word": fixture}})
    assert masked["credentials"] == "***"
    assert "operator" not in str(masked)


def test_non_secret_keys_and_counters_stay_readable() -> None:
    payload = {
        "group_key": "content_source:git_history",
        "groups_by_key": {"a": 1},
        "secret_alert_count": 3,
        "detector": "github_token",
        "file_path": "app/config.py",
        "has_token": True,
        "token": "",
    }
    assert mask_sensitive_values(payload) == payload


def test_masking_does_not_mutate_input() -> None:
    fixture = _value(30)
    original = {"nested": {"apiToken": fixture}}
    mask_sensitive_values(original)
    assert original["nested"]["apiToken"] == fixture


def _session_with_repository():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session, sessionmaker
    from sqlalchemy.pool import StaticPool

    import app.models.entities  # noqa: F401
    from app.db.base import Base
    from app.models.entities import Repository

    engine = create_engine(
        "sqlite://",
        future=True,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, future=True, class_=Session)
    session = factory()
    repository = Repository(
        source_type="github",
        owner="Feberdin",
        name="core",
        full_name="Feberdin/core",
        local_path="/tmp/core",
        risk_score=10.0,
    )
    session.add(repository)
    session.flush()
    return factory, session, repository


def test_system_debug_export_masks_scan_result_details() -> None:
    from datetime import UTC, datetime

    from app.models.entities import ScanResult
    from app.services.reporting import ReportingService

    _factory, session, repository = _session_with_repository()
    fixture = _value(40, seed="d")
    session.add(
        ScanResult(
            repository_id=repository.id,
            scanner_name="secret_scanner",
            status="success",
            findings_count=1,
            started_at=datetime(2026, 12, 1, 10, 0, tzinfo=UTC),
            completed_at=datetime(2026, 12, 1, 10, 1, tzinfo=UTC),
            details_json={"sample_findings": [{"detector": "github_token", "to" + "ken": fixture}]},
        )
    )
    session.commit()

    export_payload = ReportingService().build_system_debug_export(session, repository.id)

    details = export_payload["recent_scan_results"][0]["details"]
    assert details["sample_findings"][0]["detector"] == "github_token"
    assert fixture[3:-3] not in str(export_payload)


def test_dependencies_endpoint_masks_metadata() -> None:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.api.routes import router as api_router
    from app.core.config import Settings, get_settings
    from app.db.session import get_db_session
    from app.models.entities import Dependency

    factory, session, repository = _session_with_repository()
    fixture = _value(40, seed="m")
    session.add(
        Dependency(
            repository_id=repository.id,
            package_name="requests",
            version="2.0.0",
            ecosystem="pypi",
            manifest_path="requirements.txt",
            metadata_json={"section": "main", "index_" + "token": fixture},
        )
    )
    session.commit()
    session.close()

    def override_db_session():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app = FastAPI()
    app.include_router(api_router)
    app.dependency_overrides[get_db_session] = override_db_session
    read_credential = "read-fixture-" + "masking"
    app.dependency_overrides[get_settings] = lambda: Settings(read_api_token=read_credential)
    response = TestClient(app, headers={"Authorization": f"Bearer {read_credential}"}).get("/dependencies")

    assert response.status_code == 200
    assert response.json()[0]["metadata"]["section"] == "main"
    assert fixture[3:-3] not in response.text


@pytest.mark.parametrize(
    "key",
    [
        "passphrase",
        "pwd",
        "db_pass",
        "auth_header",
        "basic_auth",
        "bearer",
        "jwt",
        "session_id",
        "privkey",
        "private_key_pem",
        "key_data",
        "keyValue",
        "dsn",
        "connection_string",
        "database_url",
        "webhook_url",
        "creds",
        "sshKey",
        "SSHKEY",
        "hmackey",
        "excerpt",
        "".join(chr(ord(c) + 0xFEE0) for c in "token"),  # fullwidth variant
    ],
)
def test_review_round_one_key_variants_are_masked(key: str) -> None:
    fixture = _value(40, seed="r")
    masked = mask_sensitive_values({key: fixture})
    assert fixture[3:-3] not in str(masked)


def test_author_and_grouping_fields_stay_readable() -> None:
    payload = {"author": "Feberdin", "commit_author": "ci", "group_key": "x", "detector": "jwt"}
    assert mask_sensitive_values(payload) == payload


def test_short_excerpt_preview_is_hidden_in_outputs() -> None:
    masked = mask_sensitive_values({"sample_findings": [{"detector": "github_token", "excerpt": "abcd...wxyz"}]})
    assert masked["sample_findings"][0]["excerpt"] == "***"
    assert masked["sample_findings"][0]["detector"] == "github_token"
