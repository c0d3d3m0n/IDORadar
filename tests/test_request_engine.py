"""Tests for the Request Manipulation Engine."""

from unittest.mock import MagicMock

from src.modules.request_engine import RequestManipulationEngine, ManipulatedRequest
from src.models.models import AuthType


engine = RequestManipulationEngine()


def _make_captured_request(
    id=1,
    method="GET",
    url="https://api.example.com/api/users/101",
    path="/api/users/101",
    request_headers=None,
    request_body=None,
):
    """Build a mock CapturedRequest object."""
    req = MagicMock()
    req.id = id
    req.method = method
    req.url = url
    req.path = path
    req.request_headers = request_headers or {
        "Authorization": "Bearer original-token"
    }
    req.request_body = request_body
    return req


def _make_auth_config(role_name, token_value, auth_type=AuthType.JWT, is_active=True, headers=None):
    cfg = MagicMock()
    cfg.role_name = role_name
    cfg.token_value = token_value
    cfg.auth_type = auth_type
    cfg.is_active = is_active
    cfg.headers = headers
    return cfg


class TestTokenSwapping:

    def test_swap_generates_requests_for_each_role(self):
        request = _make_captured_request()
        configs = [
            _make_auth_config("admin", "admin-token"),
            _make_auth_config("user", "user-token"),
            _make_auth_config("guest", "guest-token"),
        ]
        results = engine.generate_token_swap_requests(
            request, configs, source_role="admin"
        )
        # Should create swaps for user and guest (not admin)
        assert len(results) == 2
        roles = {r.target_role for r in results}
        assert roles == {"user", "guest"}

    def test_swap_replaces_bearer_token(self):
        request = _make_captured_request()
        configs = [_make_auth_config("attacker", "attacker-token")]
        results = engine.generate_token_swap_requests(
            request, configs, source_role="victim"
        )
        assert len(results) == 1
        assert results[0].headers["Authorization"] == "Bearer attacker-token"

    def test_skip_inactive_configs(self):
        request = _make_captured_request()
        configs = [_make_auth_config("attacker", "token", is_active=False)]
        results = engine.generate_token_swap_requests(
            request, configs, source_role="victim"
        )
        assert len(results) == 0


class TestIDORGeneration:

    def test_idor_generates_replacement_ids(self):
        request = _make_captured_request(
            url="https://api.example.com/api/users/101"
        )
        results = engine.generate_idor_requests(request)
        assert len(results) > 0
        urls = {r.url for r in results}
        assert "https://api.example.com/api/users/102" in urls
        assert "https://api.example.com/api/users/100" in urls

    def test_idor_no_ids_returns_empty(self):
        request = _make_captured_request(
            url="https://api.example.com/api/users"
        )
        results = engine.generate_idor_requests(request)
        assert len(results) == 0

    def test_idor_boundary_values(self):
        request = _make_captured_request(
            url="https://api.example.com/api/orders/5"
        )
        results = engine.generate_idor_requests(request)
        urls = {r.url for r in results}
        assert "https://api.example.com/api/orders/0" in urls
        assert "https://api.example.com/api/orders/1" in urls


class TestRemoveAuth:

    def test_remove_auth_header(self):
        request = _make_captured_request(
            request_headers={"Authorization": "Bearer token123", "Content-Type": "application/json"}
        )
        results = engine.generate_remove_auth_requests(request)
        assert len(results) == 1
        assert "Authorization" not in results[0].headers
        assert results[0].headers["Content-Type"] == "application/json"
        assert results[0].target_role == "unauthenticated"

    def test_no_auth_header_returns_empty(self):
        request = _make_captured_request(
            request_headers={"Content-Type": "application/json"}
        )
        results = engine.generate_remove_auth_requests(request)
        assert len(results) == 0
