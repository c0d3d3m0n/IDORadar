"""Phase 2 auth scan tests."""

from __future__ import annotations

import asyncio
import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from src.api.deps import get_db
from src.api.main import app
from src.core.database import Base
from src.phase1.models.request import IDORequest
from src.phase2.models.test_result import TestStatus as Phase2TestStatus


TEST_DATABASE_URL = "sqlite://"
test_engine = create_engine(
    TEST_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


def override_get_db():
    db = TestSessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture(autouse=True)
def setup_db():
    Base.metadata.create_all(bind=test_engine)
    yield
    Base.metadata.drop_all(bind=test_engine)


@pytest.fixture(autouse=True)
def db_override():
    previous = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = override_get_db
    yield
    if previous is None:
        app.dependency_overrides.pop(get_db, None)
    else:
        app.dependency_overrides[get_db] = previous


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def auth_headers(client):
    client.post(
        "/api/auth/register",
        json={
            "username": "scanuser",
            "email": "scanuser@example.com",
            "password": "SecurePass123",
        },
    )
    login_response = client.post(
        "/api/auth/login",
        json={"username": "scanuser", "password": "SecurePass123"},
    )
    token = login_response.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def workspace_and_request(client, auth_headers):
    workspace_response = client.post(
        "/api/v1/workspaces",
        json={"name": "Phase 2 Workspace", "target_base_url": "https://api.example.com"},
        headers=auth_headers,
    )
    workspace_id = workspace_response.json()["data"]["id"]

    request_payload = IDORequest(
        method="GET",
        url="https://api.example.com/users/1001",
        headers={"Authorization": auth_headers["Authorization"]},
        query_params={},
        cookies={},
        name="JWT Request",
        source="manual",
        workspace_id=workspace_id,
    )

    save_response = client.post(
        f"/api/v1/workspaces/{workspace_id}/requests",
        json=request_payload.model_dump(mode="json"),
        headers=auth_headers,
    )
    request_id = save_response.json()["data"]["id"]
    return workspace_id, request_id


class FakeExecutor:
    async def execute(self, request):
        from src.phase1.models.request import ExecutionResult

        auth_header = request.headers.get("Authorization", "")
        if not auth_header:
            return ExecutionResult(
                request_id=request.id,
                status_code=401,
                response_headers={"content-type": "application/json"},
                response_body='{"error":"unauthorized"}',
                response_time_ms=5.0,
            )

        token = auth_header.replace("Bearer ", "")
        if token.endswith("."):
            return ExecutionResult(
                request_id=request.id,
                status_code=200,
                response_headers={"content-type": "application/json"},
                response_body='{"id":1001,"name":"Alice","role":"user"}',
                response_time_ms=5.0,
            )

        return ExecutionResult(
            request_id=request.id,
            status_code=200,
            response_headers={"content-type": "application/json"},
            response_body='{"id":1001,"name":"Alice","role":"user"}',
            response_time_ms=5.0,
        )


@pytest.mark.asyncio
async def test_auth_scan_route_runs_jwt_attacks(client, auth_headers, workspace_and_request, monkeypatch):
    workspace_id, request_id = workspace_and_request

    from src.api.routes import scans

    monkeypatch.setattr(scans, "HttpExecutor", lambda: FakeExecutor())

    response = client.post(
        "/api/v1/scans/auth",
        json={"request_id": request_id, "workspace_id": workspace_id},
        headers=auth_headers,
    )
    assert response.status_code == 200
    scan_id = response.json()["data"]["scan_id"]

    scan_data = None
    for _ in range(60):
        poll = client.get(f"/api/v1/scans/{scan_id}", headers=auth_headers)
        assert poll.status_code == 200
        scan_data = poll.json()["data"]
        if scan_data["finished_at"] is not None:
            break
        await asyncio.sleep(0.05)

    assert scan_data is not None
    assert scan_data["total_tests_run"] >= 2
    test_ids = {finding["test_id"] for finding in scan_data["findings"]}
    assert "jwt_alg_none_001" in test_ids
    assert "jwt_missing_auth_007" in test_ids

    alg_none_finding = next(finding for finding in scan_data["findings"] if finding["test_id"] == "jwt_alg_none_001")
    missing_auth_finding = next(finding for finding in scan_data["findings"] if finding["test_id"] == "jwt_missing_auth_007")
    assert alg_none_finding["status"] == Phase2TestStatus.VULNERABLE.value
    assert missing_auth_finding["status"] == Phase2TestStatus.SAFE.value
