"""Common helpers for Phase 2 scanners."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any, Dict, List, Optional

from jose import jwt

from src.phase1.models.request import AuthType, IDORequest
from src.phase2.models.test_result import Severity, TestResult, TestStatus


COMMON_JWT_SECRETS = [
    "secret", "password", "123456", "jwt_secret", "mysecret",
    "secret123", "your-256-bit-secret", "supersecret", "password123",
    "admin", "test", "development", "production", "key", "privatekey",
    "jwttoken", "token", "auth", "authentication", "hs256",
    "secretkey", "my_secret_key", "jwt", "1234567890", "qwerty",
    "abc123", "letmein", "welcome", "monkey", "dragon",
    "changeme", "iloveyou", "12345678", "sunshine", "master",
    "passw0rd", "baseball", "football", "shadow", "trustno1",
    "letmein123", "admin123", "qwerty123", "secret_key", "private_key",
    "jwtkey", "apikey", "openai", "github", "password1",
    "foobar", "sample", "default", "testing", "debug",
]


def serialize_request(request: IDORequest) -> Dict[str, Any]:
    return request.model_dump(mode="json")


def serialize_response(response) -> Dict[str, Any]:
    return response.model_dump(mode="json")


def make_test_result(
    *,
    test_id: str,
    test_name: str,
    category: str,
    sub_category: str,
    severity: Severity,
    status: TestStatus,
    request: IDORequest,
    evidence: str,
    remediation: str,
    cwe_id: Optional[str] = None,
    owasp_ref: Optional[str] = None,
    modified_request: Optional[Dict[str, Any]] = None,
    original_response: Optional[Dict[str, Any]] = None,
    test_response: Optional[Dict[str, Any]] = None,
) -> TestResult:
    return TestResult(
        test_id=test_id,
        test_name=test_name,
        category=category,
        sub_category=sub_category,
        severity=severity,
        status=status,
        original_request=serialize_request(request),
        modified_request=modified_request,
        original_response=original_response,
        test_response=test_response,
        evidence=evidence,
        remediation=remediation,
        cwe_id=cwe_id,
        owasp_ref=owasp_ref,
    )


def _set_alg_none(token: str) -> str:
    parts = token.split(".")
    if len(parts) < 2:
        return token
    header = json.loads(base64.urlsafe_b64decode(_pad(parts[0])).decode("utf-8"))
    header["alg"] = "none"
    encoded_header = _b64(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    return f"{encoded_header}.{parts[1]}."


def unsigned_jwt_from_payload(payload: Dict[str, Any], header: Optional[Dict[str, Any]] = None) -> str:
    jwt_header = {"alg": "none", "typ": "JWT"}
    if header:
        jwt_header.update(header)
        jwt_header["alg"] = "none"
    encoded_header = _b64(json.dumps(jwt_header, separators=(",", ":")).encode("utf-8"))
    encoded_payload = _b64(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    return f"{encoded_header}.{encoded_payload}."


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("utf-8").rstrip("=")


def _pad(value: str) -> str:
    return value + "=" * (-len(value) % 4)


def _try_hs256_sign(payload: Dict[str, Any], secret: str) -> Optional[str]:
    try:
        return jwt.encode(payload, secret, algorithm="HS256")
    except Exception:
        return None


def guess_jwt_secret(token: str) -> Optional[str]:
    try:
        header = jwt.get_unverified_header(token)
        payload = jwt.get_unverified_claims(token)
    except Exception:
        return None

    if header.get("alg", "").upper() != "HS256":
        return None

    for secret in COMMON_JWT_SECRETS:
        try:
            jwt.decode(token, secret, algorithms=["HS256"])
            return secret
        except Exception:
            continue
    return None


def request_without_auth(request: IDORequest) -> IDORequest:
    modified = request.model_copy(deep=True)
    modified.headers = {k: v for k, v in modified.headers.items() if k.lower() != "authorization"}
    modified.cookies = {}
    return modified


def request_without_api_key(request: IDORequest) -> IDORequest:
    modified = request.model_copy(deep=True)
    modified.headers = {
        k: v for k, v in modified.headers.items()
        if k.lower() not in {"x-api-key", "x-auth-token", "x-access-token", "api-key", "apikey", "authorization"}
    }
    for key in list(modified.query_params.keys()):
        if key.lower() in {"api_key", "token", "key", "access_token", "apikey"}:
            del modified.query_params[key]
    return modified
