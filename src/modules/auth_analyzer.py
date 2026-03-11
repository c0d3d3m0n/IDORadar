"""
Authentication Analyzer Module

Analyzes API requests to detect and extract authentication mechanisms
including JWT tokens, session cookies, API keys, and OAuth tokens.
"""

import base64
import json
import re
from dataclasses import dataclass, field
from typing import Optional

from src.models.models import AuthType


@dataclass
class AuthInfo:
    """Extracted authentication information from a request."""

    auth_type: AuthType
    token_value: str
    location: str  # "header", "cookie", "query_param"
    header_name: Optional[str] = None
    claims: Optional[dict] = None  # Decoded JWT claims (without verification)
    is_expired: Optional[bool] = None


# Common header names that carry auth tokens
_AUTH_HEADERS = {
    "authorization",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-token",
    "api-key",
    "apikey",
}

# Cookie names commonly used for sessions
_SESSION_COOKIE_NAMES = {
    "session",
    "sessionid",
    "session_id",
    "sid",
    "jsessionid",
    "phpsessid",
    "connect.sid",
    "aspsessionid",
    "token",
    "auth_token",
    "access_token",
}


class AuthenticationAnalyzer:
    """Analyzes HTTP requests to identify authentication mechanisms."""

    def analyze_request(
        self,
        headers: Optional[dict] = None,
        cookies: Optional[dict] = None,
        query_params: Optional[dict] = None,
    ) -> list[AuthInfo]:
        """
        Analyze a request and return all detected authentication mechanisms.
        """
        results: list[AuthInfo] = []

        if headers:
            results.extend(self._analyze_headers(headers))

        if cookies:
            results.extend(self._analyze_cookies(cookies))

        if query_params:
            results.extend(self._analyze_query_params(query_params))

        return results

    def detect_auth_type(
        self,
        headers: Optional[dict] = None,
        cookies: Optional[dict] = None,
        query_params: Optional[dict] = None,
    ) -> AuthType:
        """Return the primary authentication type detected."""
        infos = self.analyze_request(headers, cookies, query_params)
        if not infos:
            return AuthType.UNKNOWN
        # Prefer header-based auth, then cookie, then query param
        priority = {"header": 0, "cookie": 1, "query_param": 2}
        infos.sort(key=lambda a: priority.get(a.location, 99))
        return infos[0].auth_type

    # ── Header analysis ────────────────────────────────────────────────

    def _analyze_headers(self, headers: dict) -> list[AuthInfo]:
        results: list[AuthInfo] = []
        normalized = {k.lower(): v for k, v in headers.items()}

        # Authorization header
        auth_header = normalized.get("authorization", "")
        if auth_header:
            info = self._parse_authorization_header(auth_header)
            if info:
                results.append(info)

        # API key headers
        for hdr in _AUTH_HEADERS - {"authorization"}:
            value = normalized.get(hdr, "")
            if value:
                results.append(
                    AuthInfo(
                        auth_type=AuthType.API_KEY,
                        token_value=value,
                        location="header",
                        header_name=hdr,
                    )
                )

        return results

    def _parse_authorization_header(self, value: str) -> Optional[AuthInfo]:
        value = value.strip()

        # Bearer token
        if value.lower().startswith("bearer "):
            token = value[7:].strip()
            if self._is_jwt(token):
                claims = self._decode_jwt_claims(token)
                return AuthInfo(
                    auth_type=AuthType.JWT,
                    token_value=token,
                    location="header",
                    header_name="authorization",
                    claims=claims,
                    is_expired=self._is_jwt_expired(claims),
                )
            # Could be an OAuth token that isn't JWT-shaped
            return AuthInfo(
                auth_type=AuthType.OAUTH,
                token_value=token,
                location="header",
                header_name="authorization",
            )

        # Basic auth
        if value.lower().startswith("basic "):
            return AuthInfo(
                auth_type=AuthType.BASIC,
                token_value=value[6:].strip(),
                location="header",
                header_name="authorization",
            )

        return None

    # ── Cookie analysis ────────────────────────────────────────────────

    def _analyze_cookies(self, cookies: dict) -> list[AuthInfo]:
        results: list[AuthInfo] = []
        for name, value in cookies.items():
            if name.lower() in _SESSION_COOKIE_NAMES:
                if self._is_jwt(value):
                    claims = self._decode_jwt_claims(value)
                    results.append(
                        AuthInfo(
                            auth_type=AuthType.JWT,
                            token_value=value,
                            location="cookie",
                            header_name=name,
                            claims=claims,
                            is_expired=self._is_jwt_expired(claims),
                        )
                    )
                else:
                    results.append(
                        AuthInfo(
                            auth_type=AuthType.SESSION_COOKIE,
                            token_value=value,
                            location="cookie",
                            header_name=name,
                        )
                    )
        return results

    # ── Query parameter analysis ───────────────────────────────────────

    def _analyze_query_params(self, params: dict) -> list[AuthInfo]:
        results: list[AuthInfo] = []
        key_param_names = {"api_key", "apikey", "key", "token", "access_token"}
        for name, value in params.items():
            if name.lower() in key_param_names and value:
                if self._is_jwt(str(value)):
                    claims = self._decode_jwt_claims(str(value))
                    results.append(
                        AuthInfo(
                            auth_type=AuthType.JWT,
                            token_value=str(value),
                            location="query_param",
                            header_name=name,
                            claims=claims,
                        )
                    )
                else:
                    results.append(
                        AuthInfo(
                            auth_type=AuthType.API_KEY,
                            token_value=str(value),
                            location="query_param",
                            header_name=name,
                        )
                    )
        return results

    # ── JWT helpers ────────────────────────────────────────────────────

    @staticmethod
    def _is_jwt(token: str) -> bool:
        """Check if a string looks like a JWT (3 base64url segments)."""
        parts = token.split(".")
        if len(parts) != 3:
            return False
        try:
            for part in parts[:2]:
                # Add padding
                padded = part + "=" * (-len(part) % 4)
                base64.urlsafe_b64decode(padded)
            return True
        except Exception:
            return False

    @staticmethod
    def _decode_jwt_claims(token: str) -> Optional[dict]:
        """Decode JWT payload WITHOUT verifying the signature."""
        try:
            payload_segment = token.split(".")[1]
            padded = payload_segment + "=" * (-len(payload_segment) % 4)
            decoded = base64.urlsafe_b64decode(padded)
            return json.loads(decoded)
        except Exception:
            return None

    @staticmethod
    def _is_jwt_expired(claims: Optional[dict]) -> Optional[bool]:
        if not claims or "exp" not in claims:
            return None
        import time
        return claims["exp"] < time.time()

    # ── Extraction helpers for building auth configs ───────────────────

    def extract_cookies_from_header(self, cookie_header: str) -> dict:
        """Parse a Cookie header string into a dict."""
        cookies = {}
        for pair in cookie_header.split(";"):
            pair = pair.strip()
            if "=" in pair:
                key, _, value = pair.partition("=")
                cookies[key.strip()] = value.strip()
        return cookies
