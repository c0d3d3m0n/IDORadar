"""Phase 1 request builder and execution tests."""

from __future__ import annotations

import base64
import json

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from src.api.main import app
from src.api.deps import get_db
from src.core.database import Base
from src.phase1.executor.http_executor import execute
from src.phase1.models.request import HttpMethod, IDORequest
from src.phase1.parsers.burp_json import parse_burp_json
from src.phase1.parsers.burp_xml import parse_burp_xml
from src.phase1.parsers.manual import parse_manual_request
from src.phase1.parsers.raw_http import parse_raw_http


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
            "username": "phase1user",
            "email": "phase1@example.com",
            "password": "SecurePass123",
        },
    )
    login_response = client.post(
        "/api/auth/login",
        json={"username": "phase1user", "password": "SecurePass123"},
    )
    token = login_response.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_parse_raw_http_detects_auth_and_body():
    request = parse_raw_http(
        """GET /api/users/1001?api_key=abc123 HTTP/1.1
Host: api.example.com
Authorization: Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMDAxIiwicm9sZSI6InVzZXIiLCJleHAiOjQ3MjQ5NjgwMDB9.sig
Content-Type: application/json
Cookie: session=abc

{"key": "value"}
"""
    )

    assert request.source == "burp_paste"
    assert request.method == HttpMethod.GET
    assert request.url == "http://api.example.com/api/users/1001"
    assert request.body_type == "json"
    assert request.body == {"key": "value"}
    assert request.resource_ids == ["1001"]
    assert request.auth is not None
    assert request.auth.type.value == "bearer_jwt"
    assert request.auth.decoded_jwt["payload"]["sub"] == "1001"


def test_parse_burp_xml_and_json_round_trip():
    raw_request = b"GET /items/42 HTTP/1.1\nHost: api.example.com\nAuthorization: Basic Zm9vOmJhcg==\n\n"
    raw_response = b"HTTP/1.1 200 OK\nContent-Type: text/plain\n\nOK"
    xml_payload = f"""<items><item><host>api.example.com</host><port>443</port><protocol>https</protocol><request>{base64.b64encode(raw_request).decode()}</request><response>{base64.b64encode(raw_response).decode()}</response></item></items>"""
    json_payload = json.dumps(
        [
            {
                "request": base64.b64encode(raw_request).decode(),
                "response": base64.b64encode(raw_response).decode(),
            }
        ]
    )

    xml_requests = parse_burp_xml(xml_payload)
    json_requests = parse_burp_json(json_payload)

    assert len(xml_requests) == 1
    assert len(json_requests) == 1
    assert xml_requests[0].url == "https://api.example.com/items/42"
    assert json_requests[0].resource_ids == ["42"]
    assert xml_requests[0].metadata["baseline_response"].startswith("HTTP/1.1 200 OK")


def test_parse_manual_request_uses_detector():
    request = parse_manual_request(
        {
            "method": "POST",
            "url": "https://api.example.com/users?token=secret-123",
            "headers": {"X-API-Key": "key-value"},
            "query_params": {"token": "secret-123"},
            "cookies": {},
            "body": {"hello": "world"},
            "body_type": "json",
            "source": "manual",
            "name": "Create user",
        }
    )

    assert request.method == HttpMethod.POST
    assert request.auth is not None
    assert request.auth.type.value == "api_key_header"
    assert request.name == "Create user"
    assert request.body == {"hello": "world"}


def test_workspace_save_and_reload(client, auth_headers):
    create_response = client.post(
        "/api/v1/workspaces",
        json={"name": "Phase 1 Workspace", "target_base_url": "https://api.example.com"},
        headers=auth_headers,
    )
    assert create_response.status_code == 200
    workspace_id = create_response.json()["data"]["id"]

    request = IDORequest(
        method="GET",
        url="https://api.example.com/users/7",
        headers={"Authorization": "Bearer token"},
        query_params={},
        cookies={},
        source="manual",
        name="Get user",
    )

    save_response = client.post(
        f"/api/v1/workspaces/{workspace_id}/requests",
        json=request.model_dump(mode="json"),
        headers=auth_headers,
    )
    assert save_response.status_code == 200
    saved_id = save_response.json()["data"]["id"]

    workspace_response = client.get(f"/api/v1/workspaces/{workspace_id}", headers=auth_headers)
    assert workspace_response.status_code == 200
    workspace = workspace_response.json()["data"]
    assert workspace["name"] == "Phase 1 Workspace"
    assert workspace["requests"][0]["id"] == saved_id


@pytest.mark.asyncio
async def test_executor_returns_error_on_timeout(monkeypatch):
    request = IDORequest(method="GET", url="https://api.example.com/slow")

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def request(self, **kwargs):
            raise httpx.TimeoutException("timeout")

    monkeypatch.setattr("src.phase1.executor.http_executor.httpx.AsyncClient", lambda **kwargs: FakeClient())

    result = await execute(request)
    assert result.error is not None
    assert result.status_code == 0
