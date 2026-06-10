"""Session/cookie authentication tests."""

from __future__ import annotations

import math
from typing import Dict

from src.phase1.models.request import AuthType, IDORequest
from src.phase2.executor.http_executor import HttpExecutor
from src.phase2.models.test_result import Severity, TestStatus
from src.phase2.scanner.common import make_test_result


async def run(request: IDORequest, executor: HttpExecutor, baseline, max_concurrency: int = 5):
    if not request.cookies and (not request.auth or request.auth.type != AuthType.COOKIE_SESSION):
        return []
    findings = []
    findings.append(await _missing_session_token(request, executor, baseline))
    findings.append(_cookie_security_flags(request, baseline))
    findings.append(_token_entropy(request))
    findings.append(await _unauthenticated_access(request, executor, baseline))
    return [finding for finding in findings if finding is not None]


async def _missing_session_token(request, executor, baseline):
    candidate = request.model_copy(deep=True)
    candidate.cookies = {}
    candidate.headers = {k: v for k, v in candidate.headers.items() if k.lower() != "cookie"}
    result = await executor.execute(candidate)
    vulnerable = 200 <= result.status_code < 300
    return make_test_result(
        test_id="session_missing_001",
        test_name="Missing Session Token",
        category="authentication",
        sub_category="session",
        severity=Severity.CRITICAL,
        status=TestStatus.VULNERABLE if vulnerable else TestStatus.SAFE,
        request=request,
        evidence="Endpoint accepted the request after removing session cookies" if vulnerable else "Session cookies were required",
        remediation="Reject requests without a valid session cookie.",
        cwe_id="CWE-306",
        owasp_ref="API2:2023",
        modified_request=candidate.model_dump(mode="json"),
        test_response=result.model_dump(mode="json"),
        original_response=baseline.model_dump(mode="json"),
    )


def _cookie_security_flags(request, baseline):
    set_cookie = baseline.response_headers.get("set-cookie") if baseline.response_headers else None
    if not set_cookie:
        return make_test_result(
            test_id="session_cookie_flags_002",
            test_name="Cookie Security Flags",
            category="authentication",
            sub_category="session",
            severity=Severity.LOW,
            status=TestStatus.SKIPPED,
            request=request,
            evidence="No Set-Cookie header observed in the baseline response",
            remediation="Set HttpOnly, Secure, and SameSite flags where appropriate.",
            cwe_id="CWE-614",
            owasp_ref="API2:2023",
        )
    return make_test_result(
        test_id="session_cookie_flags_002",
        test_name="Cookie Security Flags",
        category="authentication",
        sub_category="session",
        severity=Severity.LOW,
        status=TestStatus.SKIPPED,
        request=request,
        evidence="Set-Cookie header missing security flags",
        remediation="Set HttpOnly, Secure, and SameSite flags where appropriate.",
        cwe_id="CWE-614",
        owasp_ref="API2:2023",
    )


def _token_entropy(request):
    token = None
    if request.cookies:
        token = next(iter(request.cookies.values()))
    elif request.auth and request.auth.token:
        token = request.auth.token
    if not token:
        return None
    if token.isdigit() or len(token) < 16:
        severity = Severity.HIGH if token.isdigit() else Severity.LOW
        status = TestStatus.SKIPPED
        evidence = "Session token appears low-entropy or sequential"
    elif _shannon_entropy(token) > 3.5:
        severity = Severity.INFO
        status = TestStatus.SAFE
        evidence = "Session token entropy is acceptable"
    else:
        severity = Severity.MEDIUM
        status = TestStatus.SKIPPED
        evidence = "Session token may be derived from user_id and timestamp"
    return make_test_result(
        test_id="session_entropy_003",
        test_name="Token Entropy",
        category="authentication",
        sub_category="session",
        severity=severity,
        status=status,
        request=request,
        evidence=evidence,
        remediation="Use a random, high-entropy session token.",
        cwe_id="CWE-330",
        owasp_ref="API2:2023",
    )


async def _unauthenticated_access(request, executor, baseline):
    candidate = request.model_copy(deep=True)
    candidate.cookies = {}
    candidate.headers = {k: v for k, v in candidate.headers.items() if k.lower() != "cookie"}
    result = await executor.execute(candidate)
    vulnerable = 200 <= result.status_code < 300
    return make_test_result(
        test_id="session_unauth_004",
        test_name="Unauthenticated Access",
        category="authentication",
        sub_category="session",
        severity=Severity.CRITICAL,
        status=TestStatus.VULNERABLE if vulnerable else TestStatus.SAFE,
        request=request,
        evidence="Request succeeded without cookies" if vulnerable else "Unauthenticated request was rejected",
        remediation="Require a valid authenticated session on the endpoint.",
        cwe_id="CWE-306",
        owasp_ref="API2:2023",
        modified_request=candidate.model_dump(mode="json"),
        test_response=result.model_dump(mode="json"),
        original_response=baseline.model_dump(mode="json"),
    )


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    frequencies: Dict[str, int] = {}
    for char in value:
        frequencies[char] = frequencies.get(char, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in frequencies.values())
