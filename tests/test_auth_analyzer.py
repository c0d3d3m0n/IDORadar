"""Tests for the Authentication Analyzer module."""

import time

from src.modules.auth_analyzer import AuthenticationAnalyzer, AuthInfo
from src.models.models import AuthType


analyzer = AuthenticationAnalyzer()


class TestJWTDetection:
    """Test JWT token detection and parsing."""

    # A valid-structure JWT (header.payload.signature) for testing.
    # payload = {"sub": "1234567890", "name": "Test User", "iat": 1516239022, "exp": 9999999999}
    SAMPLE_JWT = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QgVXNlciIsImlhdCI6MTUxNjIzOTAyMiwiZXhwIjo5OTk5OTk5OTk5fQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )

    EXPIRED_JWT = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QgVXNlciIsImlhdCI6MTUxNjIzOTAyMiwiZXhwIjoxfQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )

    def test_detect_bearer_jwt(self):
        headers = {"Authorization": f"Bearer {self.SAMPLE_JWT}"}
        results = analyzer.analyze_request(headers=headers)
        assert len(results) >= 1
        jwt_result = results[0]
        assert jwt_result.auth_type == AuthType.JWT
        assert jwt_result.location == "header"
        assert jwt_result.claims is not None
        assert jwt_result.claims.get("sub") == "1234567890"

    def test_detect_expired_jwt(self):
        headers = {"Authorization": f"Bearer {self.EXPIRED_JWT}"}
        results = analyzer.analyze_request(headers=headers)
        assert len(results) >= 1
        assert results[0].is_expired is True

    def test_detect_non_expired_jwt(self):
        headers = {"Authorization": f"Bearer {self.SAMPLE_JWT}"}
        results = analyzer.analyze_request(headers=headers)
        assert results[0].is_expired is False

    def test_is_jwt_check(self):
        assert analyzer._is_jwt(self.SAMPLE_JWT) is True
        assert analyzer._is_jwt("not-a-jwt") is False
        assert analyzer._is_jwt("a.b") is False
        assert analyzer._is_jwt("") is False


class TestOtherAuthTypes:
    """Test detection of non-JWT auth mechanisms."""

    def test_detect_basic_auth(self):
        headers = {"Authorization": "Basic dXNlcjpwYXNz"}
        results = analyzer.analyze_request(headers=headers)
        assert len(results) == 1
        assert results[0].auth_type == AuthType.BASIC

    def test_detect_api_key_header(self):
        headers = {"X-API-Key": "my-secret-key-123"}
        results = analyzer.analyze_request(headers=headers)
        assert len(results) == 1
        assert results[0].auth_type == AuthType.API_KEY
        assert results[0].token_value == "my-secret-key-123"

    def test_detect_session_cookie(self):
        cookies = {"session": "abc123session"}
        results = analyzer.analyze_request(cookies=cookies)
        assert len(results) == 1
        assert results[0].auth_type == AuthType.SESSION_COOKIE
        assert results[0].location == "cookie"

    def test_detect_api_key_in_query(self):
        query_params = {"api_key": "qp-key-456"}
        results = analyzer.analyze_request(query_params=query_params)
        assert len(results) == 1
        assert results[0].auth_type == AuthType.API_KEY
        assert results[0].token_value == "qp-key-456"

    def test_detect_auth_type_unknown_when_empty(self):
        result = analyzer.detect_auth_type()
        assert result == AuthType.UNKNOWN


class TestCookieParsing:
    """Test cookie header parsing."""

    def test_parse_single_cookie(self):
        cookies = analyzer.extract_cookies_from_header("session=abc123")
        assert cookies == {"session": "abc123"}

    def test_parse_multiple_cookies(self):
        cookies = analyzer.extract_cookies_from_header(
            "session=abc123; token=xyz789; other=value"
        )
        assert cookies["session"] == "abc123"
        assert cookies["token"] == "xyz789"
        assert cookies["other"] == "value"
