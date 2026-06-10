"""Tests for the API endpoints using FastAPI TestClient."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from src.core.database import Base, get_db
from src.api.main import app


# Use in-memory SQLite for testing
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
    """Create all tables before each test, drop after."""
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


client = TestClient(app)


class TestHealthEndpoints:

    def test_root(self):
        response = client.get("/")
        assert response.status_code == 200
        data = response.json()
        assert data["name"] == "IDORadar"
        assert data["status"] == "running"

    def test_health(self):
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json()["status"] == "ok"


class TestAuthEndpoints:

    def test_register_user(self):
        response = client.post(
            "/api/auth/register",
            json={
                "username": "testuser",
                "email": "test@example.com",
                "password": "SecurePass123",
            },
        )
        assert response.status_code == 201
        data = response.json()
        assert data["username"] == "testuser"
        assert data["email"] == "test@example.com"
        assert "hashed_password" not in data

    def test_register_duplicate_user(self):
        client.post(
            "/api/auth/register",
            json={
                "username": "dup_user",
                "email": "dup@example.com",
                "password": "SecurePass123",
            },
        )
        response = client.post(
            "/api/auth/register",
            json={
                "username": "dup_user",
                "email": "dup@example.com",
                "password": "SecurePass123",
            },
        )
        assert response.status_code == 409

    def test_login_success(self):
        client.post(
            "/api/auth/register",
            json={
                "username": "logintest",
                "email": "login@example.com",
                "password": "SecurePass123",
            },
        )
        response = client.post(
            "/api/auth/login",
            json={"username": "logintest", "password": "SecurePass123"},
        )
        assert response.status_code == 200
        data = response.json()
        assert "access_token" in data
        assert data["token_type"] == "bearer"

    def test_login_wrong_password(self):
        client.post(
            "/api/auth/register",
            json={
                "username": "wrongpw",
                "email": "wrongpw@example.com",
                "password": "SecurePass123",
            },
        )
        response = client.post(
            "/api/auth/login",
            json={"username": "wrongpw", "password": "WrongPassword"},
        )
        assert response.status_code == 401


def _register_and_login(username="apiuser", email="api@example.com"):
    """Helper to register a user and return auth headers."""
    client.post(
        "/api/auth/register",
        json={
            "username": username,
            "email": email,
            "password": "SecurePass123",
        },
    )
    resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": "SecurePass123"},
    )
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


class TestProjectEndpoints:

    def test_create_project(self):
        headers = _register_and_login("proj_user", "proj@test.com")
        response = client.post(
            "/api/projects/",
            json={
                "name": "Test App",
                "description": "A test application",
                "base_url": "https://api.testapp.com",
            },
            headers=headers,
        )
        assert response.status_code == 201
        data = response.json()
        assert data["name"] == "Test App"

    def test_list_projects(self):
        headers = _register_and_login("list_user", "list@test.com")
        client.post(
            "/api/projects/",
            json={"name": "App 1", "base_url": "https://app1.com"},
            headers=headers,
        )
        client.post(
            "/api/projects/",
            json={"name": "App 2", "base_url": "https://app2.com"},
            headers=headers,
        )
        response = client.get("/api/projects/", headers=headers)
        assert response.status_code == 200
        assert len(response.json()) == 2

    def test_unauthorized_without_token(self):
        response = client.get("/api/projects/")
        assert response.status_code in (401, 403)
