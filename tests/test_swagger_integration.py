"""Integration tests for Swagger/OpenAPI testing functionality."""

import json
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from src.core.database import Base, get_db
from src.api.main import app
from src.models.models import User, Project

# Test database setup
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


@pytest.fixture
def client():
    """FastAPI test client."""
    return TestClient(app)


@pytest.fixture
def test_user(client):
    """Create a test user."""
    response = client.post(
        "/api/auth/register",
        json={
            "username": "testuser",
            "email": "test@example.com",
            "password": "SecurePass123",
        },
    )
    assert response.status_code == 201
    return response.json()


@pytest.fixture
def test_project(client, test_user):
    """Create a test project."""
    # Need to login first
    login_response = client.post(
        "/api/auth/login",
        json={
            "username": "testuser",
            "password": "SecurePass123",
        },
    )
    token = login_response.json()["access_token"]

    response = client.post(
        "/api/projects/",
        json={
            "name": "Test API",
            "description": "Test project for swagger testing",
            "base_url": "http://localhost:8000",
        },
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 201
    return response.json(), token


@pytest.fixture
def sample_swagger_spec():
    """Sample OpenAPI/Swagger specification."""
    return {
        "openapi": "3.0.0",
        "info": {
            "title": "Sample API",
            "version": "1.0.0",
            "description": "A simple sample API for testing"
        },
        "servers": [
            {"url": "http://localhost:8000", "description": "Development server"}
        ],
        "paths": {
            "/api/users": {
                "get": {
                    "operationId": "listUsers",
                    "summary": "List all users",
                    "tags": ["Users"],
                    "security": [{"bearerAuth": []}],
                    "responses": {
                        "200": {
                            "description": "List of users",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "array",
                                        "items": {"type": "object"}
                                    }
                                }
                            }
                        }
                    }
                },
                "post": {
                    "operationId": "createUser",
                    "summary": "Create a new user",
                    "tags": ["Users"],
                    "security": [{"bearerAuth": []}],
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"type": "object"}
                            }
                        }
                    },
                    "responses": {
                        "201": {"description": "User created"},
                        "400": {"description": "Invalid input"}
                    }
                }
            },
            "/api/users/{userId}": {
                "get": {
                    "operationId": "getUser",
                    "summary": "Get a specific user",
                    "tags": ["Users"],
                    "security": [{"bearerAuth": []}],
                    "parameters": [
                        {
                            "name": "userId",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "integer"}
                        }
                    ],
                    "responses": {
                        "200": {"description": "User details"},
                        "404": {"description": "User not found"}
                    }
                }
            }
        },
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT"
                }
            }
        }
    }


class TestSwaggerUpload:
    """Tests for Swagger specification upload."""

    def test_upload_swagger_spec_success(self, client, test_project, sample_swagger_spec):
        """Test successful swagger specification upload."""
        project, token = test_project

        response = client.post(
            "/api/swagger/upload",
            json={
                "project_id": project["id"],
                "spec_name": "Sample API v1",
                "spec_content": json.dumps(sample_swagger_spec)
            },
            headers={"Authorization": f"Bearer {token}"},
        )

        assert response.status_code == 200
        data = response.json()
        assert data["project_id"] == project["id"]
        assert data["spec_name"] == "Sample API v1"
        assert data["endpoints_count"] == 3
        assert "bearerAuth" in data["auth_schemes"]

    def test_upload_invalid_json(self, client, test_project):
        """Test uploading invalid JSON."""
        project, token = test_project

        response = client.post(
            "/api/swagger/upload",
            json={
                "project_id": project["id"],
                "spec_name": "Invalid Spec",
                "spec_content": "{ invalid json }"
            },
            headers={"Authorization": f"Bearer {token}"},
        )

        assert response.status_code == 400
        assert "Invalid" in response.json()["detail"]

    def test_upload_missing_required_fields(self, client, test_project):
        """Test uploading spec without required fields."""
        project, token = test_project
        invalid_spec = {
            "info": {"title": "Missing Paths"}
            # Missing paths and openapi version
        }

        response = client.post(
            "/api/swagger/upload",
            json={
                "project_id": project["id"],
                "spec_name": "Invalid",
                "spec_content": json.dumps(invalid_spec)
            },
            headers={"Authorization": f"Bearer {token}"},
        )

        assert response.status_code == 400


class TestEndpointExtraction:
    """Tests for endpoint extraction."""

    def test_get_endpoints(self, client, test_project, sample_swagger_spec):
        """Test retrieving extracted endpoints."""
        project, token = test_project

        # Upload spec first
        client.post(
            "/api/swagger/upload",
            json={
                "project_id": project["id"],
                "spec_name": "Sample API",
                "spec_content": json.dumps(sample_swagger_spec)
            },
            headers={"Authorization": f"Bearer {token}"},
        )

        # Get endpoints
        response = client.get(
            f"/api/swagger/endpoints/{project['id']}",
            headers={"Authorization": f"Bearer {token}"},
        )

        assert response.status_code == 200
        data = response.json()
        assert data["total"] == 3
        assert len(data["endpoints"]) == 3

        # Verify endpoint details
        endpoints = data["endpoints"]
        get_user_endpoint = next(
            (ep for ep in endpoints if ep["operationId"] == "getUser"),
            None
        )
        assert get_user_endpoint is not None
        assert get_user_endpoint["method"] == "GET"
        assert "{userId}" in get_user_endpoint["path"]
        assert get_user_endpoint["security_required"] is True

    def test_get_endpoints_not_found(self, client, test_project):
        """Test getting endpoints for project without uploaded spec."""
        project, token = test_project

        response = client.get(
            f"/api/swagger/endpoints/{project['id']}",
            headers={"Authorization": f"Bearer {token}"},
        )

        assert response.status_code == 404


class TestEnvironmentVariables:
    """Tests for environment variables management."""

    def test_add_environment_variables(self, client, test_project, sample_swagger_spec):
        """Test adding environment variables."""
        project, token = test_project

        # Upload spec first
        client.post(
            "/api/swagger/upload",
            json={
                "project_id": project["id"],
                "spec_name": "Sample API",
                "spec_content": json.dumps(sample_swagger_spec)
            },
            headers={"Authorization": f"Bearer {token}"},
        )

        # Add variables
        response = client.post(
            "/api/swagger/env-variables",
            json={
                "project_id": project["id"],
                "variables": [
                    {
                        "key": "AUTH_TOKEN",
                        "value": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
                        "is_sensitive": True
                    },
                    {
                        "key": "BASE_URL",
                        "value": "http://localhost:8000",
                        "is_sensitive": False
                    }
                ]
            },
            headers={"Authorization": f"Bearer {token}"},
        )

        assert response.status_code == 200
        data = response.json()
        assert data["project_id"] == project["id"]
        assert data["variables_count"] == 2

    def test_add_sensitive_variables(self, client, test_project, sample_swagger_spec):
        """Test adding sensitive environment variables."""
        project, token = test_project

        # Upload spec
        client.post(
            "/api/swagger/upload",
            json={
                "project_id": project["id"],
                "spec_name": "Sample API",
                "spec_content": json.dumps(sample_swagger_spec)
            },
            headers={"Authorization": f"Bearer {token}"},
        )

        # Add sensitive variable
        response = client.post(
            "/api/swagger/env-variables",
            json={
                "project_id": project["id"],
                "variables": [
                    {
                        "key": "API_KEY_SECRET",
                        "value": "super_secret_key_12345",
                        "is_sensitive": True
                    }
                ]
            },
            headers={"Authorization": f"Bearer {token}"},
        )

        assert response.status_code == 200


class TestTestGeneration:
    """Tests for test case generation."""

    def test_generate_tests(self, client, test_project, sample_swagger_spec):
        """Test generating test cases."""
        project, token = test_project

        # Upload spec
        client.post(
            "/api/swagger/upload",
            json={
                "project_id": project["id"],
                "spec_name": "Sample API",
                "spec_content": json.dumps(sample_swagger_spec)
            },
            headers={"Authorization": f"Bearer {token}"},
        )

        # Generate tests
        response = client.post(
            "/api/swagger/generate-tests",
            json={
                "project_id": project["id"],
                "include_auth_tests": True,
                "include_idor_tests": True,
                "include_parameter_tests": True
            },
            headers={"Authorization": f"Bearer {token}"},
        )

        assert response.status_code == 200
        data = response.json()
        assert data["project_id"] == project["id"]
        assert data["total_tests"] > 0
        assert len(data["test_plans"]) == data["total_tests"]

    def test_generate_tests_without_spec(self, client, test_project):
        """Test generating tests without uploading spec."""
        project, token = test_project

        response = client.post(
            "/api/swagger/generate-tests",
            json={
                "project_id": project["id"],
                "include_auth_tests": True,
                "include_idor_tests": True,
                "include_parameter_tests": True
            },
            headers={"Authorization": f"Bearer {token}"},
        )

        assert response.status_code == 404


class TestTestExecution:
    """Tests for test execution."""

    @pytest.mark.asyncio
    async def test_execute_tests(self, client, test_project, sample_swagger_spec):
        """Test executing test cases."""
        project, token = test_project

        # Upload spec
        client.post(
            "/api/swagger/upload",
            json={
                "project_id": project["id"],
                "spec_name": "Sample API",
                "spec_content": json.dumps(sample_swagger_spec)
            },
            headers={"Authorization": f"Bearer {token}"},
        )

        # Generate tests
        client.post(
            "/api/swagger/generate-tests",
            json={
                "project_id": project["id"],
                "include_auth_tests": True,
                "include_idor_tests": True,
                "include_parameter_tests": True
            },
            headers={"Authorization": f"Bearer {token}"},
        )

        # Execute tests
        response = client.post(
            "/api/swagger/execute-tests",
            json={
                "project_id": project["id"],
            },
            headers={"Authorization": f"Bearer {token}"},
        )

        assert response.status_code == 200
        data = response.json()
        assert data["project_id"] == project["id"]
        assert "total_tests" in data
        assert "passed" in data
        assert "failed" in data
        assert "errors" in data

    def test_execute_tests_missing_generation(self, client, test_project, sample_swagger_spec):
        """Test executing tests without generating them first."""
        project, token = test_project

        # Upload spec but don't generate tests
        client.post(
            "/api/swagger/upload",
            json={
                "project_id": project["id"],
                "spec_name": "Sample API",
                "spec_content": json.dumps(sample_swagger_spec)
            },
            headers={"Authorization": f"Bearer {token}"},
        )

        response = client.post(
            "/api/swagger/execute-tests",
            json={
                "project_id": project["id"],
            },
            headers={"Authorization": f"Bearer {token}"},
        )

        assert response.status_code == 404


class TestSwaggerParser:
    """Unit tests for SwaggerParser."""

    def test_parse_valid_swagger_json(self, sample_swagger_spec):
        """Test parsing valid Swagger/OpenAPI JSON."""
        from src.modules.swagger_parser import SwaggerParser

        parser = SwaggerParser()
        spec = parser.parse_swagger_json(json.dumps(sample_swagger_spec))

        assert spec["openapi"] == "3.0.0"
        assert spec["info"]["title"] == "Sample API"

    def test_extract_endpoints(self, sample_swagger_spec):
        """Test extracting endpoints from spec."""
        from src.modules.swagger_parser import SwaggerParser

        parser = SwaggerParser()
        parser.parse_swagger_json(json.dumps(sample_swagger_spec))
        endpoints = parser.extract_endpoints()

        assert len(endpoints) == 3
        assert any(ep["method"] == "GET" for ep in endpoints)
        assert any(ep["method"] == "POST" for ep in endpoints)

    def test_extract_auth_schemes(self, sample_swagger_spec):
        """Test extracting auth schemes."""
        from src.modules.swagger_parser import SwaggerParser

        parser = SwaggerParser()
        parser.parse_swagger_json(json.dumps(sample_swagger_spec))
        schemes = parser.extract_auth_schemes()

        assert "bearerAuth" in schemes


class TestEnvironmentManager:
    """Unit tests for EnvironmentManager."""

    def test_add_and_get_variable(self):
        """Test adding and retrieving variables."""
        from src.modules.env_manager import EnvironmentManager

        manager = EnvironmentManager()
        manager.add_variable("TEST_VAR", "test_value")

        assert manager.get_variable("TEST_VAR") == "test_value"

    def test_sensitive_variable_encryption(self):
        """Test that sensitive variables are encrypted."""
        from src.modules.env_manager import EnvironmentManager

        manager = EnvironmentManager()
        manager.add_variable("SECRET_TOKEN", "secret_123", is_sensitive=True)

        # Stored value should be encrypted
        stored_value = manager.variables["SECRET_TOKEN"]
        assert stored_value != "secret_123"

        # Retrieved value should be decrypted
        assert manager.get_variable("SECRET_TOKEN") == "secret_123"

    def test_variable_substitution(self):
        """Test variable substitution in strings."""
        from src.modules.env_manager import EnvironmentManager

        manager = EnvironmentManager()
        manager.add_variable("AUTH_TOKEN", "Bearer token123")
        manager.add_variable("BASE_URL", "http://api.example.com")

        result = manager.substitute_variables(
            "GET {{BASE_URL}}/users with {{AUTH_TOKEN}}"
        )

        assert result == "GET http://api.example.com/users with Bearer token123"

    def test_dict_substitution(self):
        """Test variable substitution in dictionaries."""
        from src.modules.env_manager import EnvironmentManager

        manager = EnvironmentManager()
        manager.add_variable("AUTH_TOKEN", "Bearer token123")

        data = {
            "headers": {
                "Authorization": "{{AUTH_TOKEN}}"
            },
            "body": {
                "nested": "value"
            }
        }

        result = manager.substitute_in_dict(data)

        assert result["headers"]["Authorization"] == "Bearer token123"
