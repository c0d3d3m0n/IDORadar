"""Basic auth tests."""

from __future__ import annotations

import base64

from src.phase1.models.request import AuthType, IDORequest
from src.phase2.executor.http_executor import HttpExecutor
from src.phase2.models.test_result import Severity, TestStatus
from src.phase2.scanner.common import make_test_result, request_without_auth


DEFAULT_PAIRS = [
    ("admin", "admin"), ("admin", "password"), ("admin", "123456"), ("admin", "admin123"),
    ("root", "root"), ("root", "password"), ("user", "user"), ("test", "test"),
    ("guest", "guest"), ("api", "api"), ("service", "service"), ("demo", "demo"),
]


async def run(request: IDORequest, executor: HttpExecutor, baseline, max_concurrency: int = 5):
    if not request.auth or request.auth.type != AuthType.BASIC:
        return []
    findings = []
    findings.append(await _remove_auth(request, executor, baseline))
    findings.append(await _default_credentials(request, executor, baseline))
    findings.append(_credentials_in_url(request))
    return [finding for finding in findings if finding is not None]


async def _remove_auth(request, executor, baseline):
    candidate = request_without_auth(request)
    result = await executor.execute(candidate)
    vulnerable = 200 <= result.status_code < 300
    return make_test_result(
        test_id="basic_remove_auth_001",
        test_name="Remove Authorization Header",
        category="authentication",
        sub_category="basic",
        severity=Severity.CRITICAL,
        status=TestStatus.VULNERABLE if vulnerable else TestStatus.SAFE,
        request=request,
        evidence="Endpoint succeeded without Basic auth" if vulnerable else "Basic auth was required",
        remediation="Require Basic auth or migrate to a stronger auth mechanism.",
        cwe_id="CWE-306",
        owasp_ref="API2:2023",
        modified_request=candidate.model_dump(mode="json"),
        test_response=result.model_dump(mode="json"),
        original_response=baseline.model_dump(mode="json"),
    )


async def _default_credentials(request, executor, baseline):
    for username, password in DEFAULT_PAIRS:
        candidate = request.model_copy(deep=True)
        candidate.headers["Authorization"] = "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()
        result = await executor.execute(candidate)
        if 200 <= result.status_code < 300:
            return make_test_result(
                test_id="basic_default_creds_002",
                test_name="Default Credentials",
                category="authentication",
                sub_category="basic",
                severity=Severity.CRITICAL,
                status=TestStatus.VULNERABLE,
                request=request,
                evidence=f"Default credentials accepted: {username}:{password}",
                remediation="Disable default credentials and require unique secrets.",
                cwe_id="CWE-798",
                owasp_ref="API2:2023",
                modified_request=candidate.model_dump(mode="json"),
                test_response=result.model_dump(mode="json"),
                original_response=baseline.model_dump(mode="json"),
            )
    return make_test_result(
        test_id="basic_default_creds_002",
        test_name="Default Credentials",
        category="authentication",
        sub_category="basic",
        severity=Severity.INFO,
        status=TestStatus.SAFE,
        request=request,
        evidence="No default credential pair was accepted",
        remediation="Disable default credentials and require unique secrets.",
        cwe_id="CWE-798",
        owasp_ref="API2:2023",
        original_response=baseline.model_dump(mode="json"),
    )


def _credentials_in_url(request):
    if "@" in request.url and "://" in request.url:
        return make_test_result(
            test_id="basic_url_003",
            test_name="Credentials in URL",
            category="authentication",
            sub_category="basic",
            severity=Severity.HIGH,
            status=TestStatus.SKIPPED,
            request=request,
            evidence="Credentials embedded in URL — visible in server logs",
            remediation="Remove credentials from URLs and use headers instead.",
            cwe_id="CWE-598",
            owasp_ref="API2:2023",
        )
    return make_test_result(
        test_id="basic_url_003",
        test_name="Credentials in URL",
        category="authentication",
        sub_category="basic",
        severity=Severity.LOW,
        status=TestStatus.SAFE,
        request=request,
        evidence="No URL-embedded credentials were detected",
        remediation="Remove credentials from URLs and use headers instead.",
        cwe_id="CWE-598",
        owasp_ref="API2:2023",
    )
