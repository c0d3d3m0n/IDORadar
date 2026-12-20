"""Generic runner for data-driven passive authentication checks."""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from src.phase1.models.request import IDORequest
from src.phase2.models.test_definition import TestDefinition
from src.phase2.models.test_result import (
    ScanResult,
    Severity,
    TestResult,
    TestStatus,
)
from src.phase2.scanner.analysis_strategies import (
    AnalysisOutcome,
    get_analyzer,
)
from src.phase2.scanner.applicability import get_applicable_tests
from src.phase2.scanner.registry import load_test_registry
from src.phase2.scanner.severity_resolver import resolve_severity

logger = logging.getLogger(__name__)
_SENSITIVE_NAME = re.compile(
    r"(?:token|secret|password|credential|api.?key|authorization|cookie|session|signature)",
    re.IGNORECASE,
)
_SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "set-cookie",
    "proxy-authorization",
    "x-api-key",
}
_REDACTED = "[REDACTED]"


async def run_auth_scan(
    request: IDORequest,
    definitions: Optional[List[TestDefinition]] = None,
) -> ScanResult:
    """Run configured read-only checks against captured request data."""
    started_at = datetime.now(timezone.utc)
    test_definitions = (
        definitions if definitions is not None else load_test_registry()
    )
    if not test_definitions:
        raise RuntimeError("No passive test definitions are available.")

    original_request = _serialize_request(request)
    baseline = _captured_response(request)
    results: List[TestResult] = []
    for definition in get_applicable_tests(request, test_definitions):
        try:
            analyzer = get_analyzer(definition.analysis.strategy)
            outcomes = analyzer(request, baseline, definition.analysis.params)
            if not outcomes:
                outcomes = [
                    AnalysisOutcome(
                        status=TestStatus.SKIPPED,
                        evidence="The required captured evidence was unavailable.",
                    )
                ]
        except Exception as exc:
            logger.exception(
                "Passive analyzer '%s' failed for definition '%s'",
                definition.analysis.strategy,
                definition.id,
            )
            outcomes = [
                AnalysisOutcome(
                    status=TestStatus.ERROR,
                    evidence=f"Passive analysis failed: {exc}",
                )
            ]

        for index, outcome in enumerate(outcomes, start=1):
            results.append(
                _make_result(
                    definition,
                    outcome,
                    original_request,
                    baseline,
                    index,
                    len(outcomes),
                )
            )

    finished_at = datetime.now(timezone.utc)
    executed_results = [
        result for result in results if result.status != TestStatus.SKIPPED
    ]
    return ScanResult(
        scan_id="",
        workspace_id=request.workspace_id or "",
        request_id=request.id,
        started_at=started_at.isoformat(),
        finished_at=finished_at.isoformat(),
        findings=results,
        total_tests_run=len(executed_results),
        vulnerable_count=sum(
            result.status == TestStatus.VULNERABLE
            for result in executed_results
        ),
        safe_count=sum(
            result.status == TestStatus.SAFE for result in executed_results
        ),
        error_count=sum(
            result.status == TestStatus.ERROR for result in executed_results
        ),
    )


def _make_result(
    definition: TestDefinition,
    outcome: AnalysisOutcome,
    original_request: Dict[str, Any],
    baseline: Optional[Dict[str, Any]],
    index: int,
    outcome_count: int,
) -> TestResult:
    severity = definition.base_severity
    if outcome.status == TestStatus.VULNERABLE:
        severity = (
            resolve_severity(
                definition.base_severity, outcome.evidence_strength
            )
            or definition.base_severity
        )
    elif outcome.status in {TestStatus.ERROR, TestStatus.SKIPPED}:
        severity = Severity.INFO

    test_id = (
        definition.id if outcome_count == 1 else f"{definition.id}_{index}"
    )
    return TestResult(
        test_id=test_id,
        test_name=definition.name,
        category=definition.category,
        sub_category=definition.sub_category,
        severity=severity,
        status=outcome.status,
        original_request=original_request,
        original_response=_sanitize_response(baseline),
        evidence=outcome.evidence,
        remediation=definition.remediation,
        cwe_id=definition.cwe_id,
        owasp_ref=definition.owasp_ref,
    )


def _captured_response(request: IDORequest) -> Optional[Dict[str, Any]]:
    response = request.metadata.get("baseline_response_data")
    if isinstance(response, dict):
        headers = response.get("headers", response.get("response_headers", {}))
        return {
            "status_code": response.get("status_code"),
            "headers": headers if isinstance(headers, dict) else {},
        }

    raw_response = request.metadata.get("baseline_response")
    if not isinstance(raw_response, str) or not raw_response.strip():
        return None

    head = re.split(r"\r?\n\r?\n", raw_response, maxsplit=1)[0]
    lines = head.splitlines()
    status_code = None
    if lines:
        status_match = re.match(r"HTTP/\S+\s+(\d{3})", lines[0])
        if status_match:
            status_code = int(status_match.group(1))

    headers: Dict[str, List[str]] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers.setdefault(key.strip(), []).append(value.strip())
    return {"status_code": status_code, "headers": headers}


def _sanitize_response(
    response: Optional[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    if not response:
        return None
    headers = response.get("headers", {})
    safe_headers = (
        {
            key: _REDACTED if _is_sensitive_header(key) else value
            for key, value in headers.items()
        }
        if isinstance(headers, dict)
        else {}
    )
    return {
        "status_code": response.get("status_code"),
        "headers": safe_headers,
    }


def _serialize_request(request: IDORequest) -> Dict[str, Any]:
    parts = urlsplit(request.url)
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    if port:
        host = f"{host}:{port}"

    safe_url_query = [
        (key, _REDACTED if _is_sensitive_name(key) else value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
    ]
    safe_url = urlunsplit(
        (
            parts.scheme,
            host,
            parts.path,
            urlencode(safe_url_query),
            parts.fragment,
        )
    )
    return {
        "id": request.id,
        "method": request.method.value,
        "url": safe_url,
        "headers": {
            key: _REDACTED if _is_sensitive_header(key) else value
            for key, value in request.headers.items()
        },
        "query_params": _sanitize_mapping(request.query_params),
        "body": _sanitize_value(request.body),
        "body_type": request.body_type,
        "cookies": {key: _REDACTED for key in request.cookies},
        "auth": (
            {
                "type": request.auth.type.value,
                "header_name": request.auth.header_name,
            }
            if request.auth
            else None
        ),
        "resource_ids": request.resource_ids,
        "source": request.source,
        "workspace_id": request.workspace_id,
        "name": request.name,
    }


def _sanitize_mapping(value: Any) -> Any:
    if not isinstance(value, dict):
        return _sanitize_value(value)
    return {
        key: _REDACTED if _is_sensitive_name(key) else _sanitize_value(item)
        for key, item in value.items()
    }


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, dict):
        return _sanitize_mapping(value)
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    return value


def _is_sensitive_name(name: str) -> bool:
    return bool(_SENSITIVE_NAME.search(name))


def _is_sensitive_header(name: str) -> bool:
    normalized = name.lower().replace("_", "-")
    return normalized in _SENSITIVE_HEADERS or _is_sensitive_name(normalized)
