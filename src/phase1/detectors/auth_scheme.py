"""Auth scheme detection for Phase 1."""

from __future__ import annotations

import base64
import json
from typing import Any, Dict, Optional

from src.phase1.models.request import AuthType, DetectedAuth


API_KEY_HEADERS = (
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "api-key",
    "apikey",
)

API_KEY_QUERY_PARAMS = (
    "api_key",
    "token",
    "key",
    "access_token",
    "apikey",
)

COOKIE_NAMES = (
    "session",
    "phpsessid",
    "jsessionid",
    "connect.sid",
    "auth_token",
    "remember_token",
)


def detect_auth_scheme(headers: Dict[str, str], query_params: Dict[str, str]) -> DetectedAuth:
    normalized_headers = {key.lower(): value for key, value in headers.items()}
    auth_header = normalized_headers.get("authorization")
    if auth_header:
        detected = _detect_from_authorization_header(auth_header)
        if detected.type != AuthType.UNKNOWN:
            return detected

    for header_name in API_KEY_HEADERS:
        if header_name in normalized_headers and normalized_headers[header_name]:
            return DetectedAuth(
                type=AuthType.API_KEY_HEADER,
                token=normalized_headers[header_name],
                header_name=header_name,
                raw_value=normalized_headers[header_name],
            )

    cookie_header = normalized_headers.get("cookie", "")
    if cookie_header:
        cookie_match = _detect_cookie_auth(cookie_header)
        if cookie_match:
            return cookie_match

    for param_name, value in query_params.items():
        if param_name.lower() in API_KEY_QUERY_PARAMS and value:
            return DetectedAuth(
                type=AuthType.API_KEY_QUERY,
                token=value,
                header_name=param_name,
                raw_value=value,
            )

    return DetectedAuth(type=AuthType.NONE)


def _detect_from_authorization_header(value: str) -> DetectedAuth:
    value = value.strip()
    lower_value = value.lower()

    if lower_value.startswith("bearer "):
        token = value[7:].strip()
        jwt_payload = _decode_jwt(token)
        auth_type = AuthType.BEARER_JWT if jwt_payload is not None else AuthType.OAUTH2
        return DetectedAuth(
            type=auth_type,
            token=token,
            header_name="authorization",
            decoded_jwt=jwt_payload,
            raw_value=value,
        )

    if lower_value.startswith("basic "):
        return DetectedAuth(
            type=AuthType.BASIC,
            token=value[6:].strip(),
            header_name="authorization",
            raw_value=value,
        )

    if lower_value.startswith("apikey "):
        token = value[7:].strip()
        return DetectedAuth(
            type=AuthType.API_KEY_HEADER,
            token=token,
            header_name="authorization",
            raw_value=value,
        )

    return DetectedAuth(type=AuthType.UNKNOWN, raw_value=value)


def _detect_cookie_auth(cookie_header: str) -> Optional[DetectedAuth]:
    cookies: Dict[str, str] = {}
    for chunk in cookie_header.split(";"):
        if "=" not in chunk:
            continue
        key, value = chunk.split("=", 1)
        cookies[key.strip().lower()] = value.strip()

    for cookie_name in COOKIE_NAMES:
        if cookie_name in cookies and cookies[cookie_name]:
            return DetectedAuth(
                type=AuthType.COOKIE_SESSION,
                token=cookies[cookie_name],
                header_name=cookie_name,
                raw_value=cookie_header,
            )

    return None


def _decode_jwt(token: str) -> Optional[Dict[str, Any]]:
    parts = token.split(".")
    if len(parts) != 3:
        return None

    try:
        header_bytes = base64.urlsafe_b64decode(_pad_base64(parts[0]))
        payload_bytes = base64.urlsafe_b64decode(_pad_base64(parts[1]))
        header = json.loads(header_bytes.decode("utf-8"))
        payload = json.loads(payload_bytes.decode("utf-8"))
        return {"header": header, "payload": payload}
    except Exception:
        return None


def _pad_base64(value: str) -> str:
    return value + "=" * (-len(value) % 4)
