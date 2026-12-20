"""Allowlisted read-only analyses used by passive YAML test definitions."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import parse_qsl, urlsplit

from src.phase1.models.request import IDORequest
from src.phase2.models.test_result import TestStatus

_SENSITIVE_NAME = re.compile(
    r"(?:token|secret|password|credential|api.?key|authorization|cookie|session|signature)",
    re.IGNORECASE,
)
_SENSITIVE_HEADER = re.compile(
    r"(?:authorization|cookie|api.?key|access.?token|auth.?token|secret|password)",
    re.IGNORECASE,
)
_SESSION_COOKIE = re.compile(
    r"(?:session|sessid|sid|auth|token)", re.IGNORECASE
)


@dataclass(frozen=True)
class AnalysisOutcome:
    status: TestStatus
    evidence: str
    evidence_strength: str = "none"
    key: Optional[str] = None


Analyzer = Callable[
    [IDORequest, Optional[Dict[str, Any]], Dict[str, Any]],
    List[AnalysisOutcome],
]
ANALYSIS_REGISTRY: Dict[str, Analyzer] = {}


def register_analyzer(name: str):
    """Register a read-only analysis strategy by a stable YAML name."""

    def decorator(function: Analyzer) -> Analyzer:
        if name in ANALYSIS_REGISTRY:
            raise ValueError(f"Passive analyzer already registered: {name}")
        ANALYSIS_REGISTRY[name] = function
        return function

    return decorator


def get_analyzer(name: str) -> Analyzer:
    try:
        return ANALYSIS_REGISTRY[name]
    except KeyError as exc:
        raise ValueError(f"Unknown passive analyzer strategy: {name}") from exc


@register_analyzer("transport_security")
def analyze_transport_security(
    request: IDORequest,
    baseline: Optional[Dict[str, Any]],
    params: Dict[str, Any],
) -> List[AnalysisOutcome]:
    url_parts = urlsplit(request.url)
    query_names = {
        key.lower()
        for key, _ in parse_qsl(url_parts.query, keep_blank_values=True)
    }
    query_names.update(key.lower() for key in request.query_params)
    has_auth_material = bool(
        (request.auth and request.auth.type.value != "none")
        or request.cookies
        or any(_is_sensitive_name(name) for name in query_names)
        or any(_SENSITIVE_HEADER.search(name) for name in request.headers)
    )
    if not has_auth_material:
        return [
            AnalysisOutcome(
                status=TestStatus.SAFE,
                evidence="No credential-like material was identified in the captured request.",
            )
        ]
    if url_parts.scheme.lower() == "http":
        return [
            AnalysisOutcome(
                status=TestStatus.VULNERABLE,
                evidence="The captured request sends authentication material over HTTP.",
                evidence_strength="confirmed",
            )
        ]
    return [
        AnalysisOutcome(
            status=TestStatus.SAFE,
            evidence="The captured request uses HTTPS for its authentication material.",
        )
    ]


@register_analyzer("query_credentials")
def analyze_query_credentials(
    request: IDORequest,
    baseline: Optional[Dict[str, Any]],
    params: Dict[str, Any],
) -> List[AnalysisOutcome]:
    names = {
        key
        for key, _ in parse_qsl(
            urlsplit(request.url).query, keep_blank_values=True
        )
    }
    names.update(request.query_params)
    sensitive_names = sorted(
        name for name in names if _is_sensitive_name(name)
    )
    if sensitive_names:
        return [
            AnalysisOutcome(
                status=TestStatus.VULNERABLE,
                evidence=(
                    "Sensitive query parameter(s) appear in the captured URL: "
                    + ", ".join(sensitive_names)
                    + ". Values are redacted."
                ),
                evidence_strength="confirmed",
            )
        ]
    return [
        AnalysisOutcome(
            status=TestStatus.SAFE,
            evidence="No sensitive query parameter names were identified.",
        )
    ]


@register_analyzer("url_credentials")
def analyze_url_credentials(
    request: IDORequest,
    baseline: Optional[Dict[str, Any]],
    params: Dict[str, Any],
) -> List[AnalysisOutcome]:
    url_parts = urlsplit(request.url)
    if url_parts.username is not None or url_parts.password is not None:
        return [
            AnalysisOutcome(
                status=TestStatus.VULNERABLE,
                evidence="The captured URL contains user information in its authority component.",
                evidence_strength="confirmed",
            )
        ]
    return [
        AnalysisOutcome(
            status=TestStatus.SAFE,
            evidence="No user information is embedded in the captured URL.",
        )
    ]


@register_analyzer("session_cookie_flag")
def analyze_session_cookie_flag(
    request: IDORequest,
    baseline: Optional[Dict[str, Any]],
    params: Dict[str, Any],
) -> List[AnalysisOutcome]:
    if not baseline:
        return [
            AnalysisOutcome(
                status=TestStatus.SKIPPED,
                evidence="No captured response is available for cookie analysis.",
            )
        ]

    cookie_headers = _set_cookie_headers(baseline.get("headers", {}))
    session_cookies = []
    for header in cookie_headers:
        segments = [segment.strip() for segment in header.split(";")]
        if not segments or "=" not in segments[0]:
            continue
        name = segments[0].split("=", 1)[0].strip()
        if _SESSION_COOKIE.search(name):
            attributes = {
                segment.split("=", 1)[0].strip().lower()
                for segment in segments[1:]
            }
            same_site = next(
                (
                    segment.split("=", 1)[1].strip().lower()
                    for segment in segments[1:]
                    if segment.lower().startswith("samesite=")
                ),
                None,
            )
            session_cookies.append((name, attributes, same_site))

    if not session_cookies:
        return [
            AnalysisOutcome(
                status=TestStatus.SKIPPED,
                evidence="No session-like Set-Cookie header was found in the captured response.",
            )
        ]

    flag = params.get("flag")
    if flag == "httponly":
        affected = [
            name
            for name, attrs, _ in session_cookies
            if "httponly" not in attrs
        ]
        evidence = "session cookie(s) missing HttpOnly"
    elif flag == "secure":
        if urlsplit(request.url).scheme.lower() != "https":
            return [
                AnalysisOutcome(
                    status=TestStatus.SKIPPED,
                    evidence="Secure-cookie validation requires a captured HTTPS request.",
                )
            ]
        affected = [
            name for name, attrs, _ in session_cookies if "secure" not in attrs
        ]
        evidence = "session cookie(s) missing Secure"
    elif flag == "samesite":
        affected = [
            name for name, _, same_site in session_cookies if same_site is None
        ]
        evidence = "session cookie(s) missing SameSite"
    elif flag == "samesite_none_secure":
        affected = [
            name
            for name, attrs, same_site in session_cookies
            if same_site == "none" and "secure" not in attrs
        ]
        evidence = "SameSite=None session cookie(s) missing Secure"
    else:
        raise ValueError(f"Unsupported session-cookie flag check: {flag!r}")

    if affected:
        return [
            AnalysisOutcome(
                status=TestStatus.VULNERABLE,
                evidence=f"The captured response has {evidence}: {', '.join(affected)}.",
                evidence_strength="confirmed",
            )
        ]
    return [
        AnalysisOutcome(
            status=TestStatus.SAFE,
            evidence=f"Captured session cookies satisfy the {flag} check.",
        )
    ]


def _set_cookie_headers(headers: Any) -> List[str]:
    if not isinstance(headers, dict):
        return []
    return [
        item
        for key, value in headers.items()
        if key.lower() == "set-cookie"
        for item in (value if isinstance(value, list) else [value])
        if isinstance(item, str)
    ]


def _is_sensitive_name(name: str) -> bool:
    return bool(_SENSITIVE_NAME.search(name))
