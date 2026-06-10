"""API key authentication tests."""

from __future__ import annotations

from src.phase1.models.request import AuthType, IDORequest
from src.phase2.executor.http_executor import HttpExecutor
from src.phase2.models.test_result import Severity, TestStatus
from src.phase2.scanner.common import make_test_result, request_without_api_key


async def run(request: IDORequest, executor: HttpExecutor, baseline, max_concurrency: int = 5):
    if not request.auth or request.auth.type not in {AuthType.API_KEY_HEADER, AuthType.API_KEY_QUERY}:
        return []
    findings = []
    findings.append(await _missing_api_key(request, executor, baseline))
    findings.append(await _empty_api_key(request, executor, baseline))
    findings.append(await _malformed_api_key(request, executor, baseline))
    findings.append(_api_key_in_url_detection(request))
    findings.append(_predictable_key_detection(request))
    return [finding for finding in findings if finding is not None]


async def _missing_api_key(request, executor, baseline):
    candidate = request_without_api_key(request)
    result = await executor.execute(candidate)
    vulnerable = 200 <= result.status_code < 300
    return make_test_result(
        test_id="apikey_missing_001",
        test_name="Missing API Key",
        category="authentication",
        sub_category="api_key",
        severity=Severity.CRITICAL,
        status=TestStatus.VULNERABLE if vulnerable else TestStatus.SAFE,
        request=request,
        evidence="Endpoint responded with 2xx after removing the API key" if vulnerable else "Missing API key was rejected",
        remediation="Require the API key on every protected request.",
        cwe_id="CWE-306",
        owasp_ref="API2:2023",
        modified_request=candidate.model_dump(mode="json"),
        test_response=result.model_dump(mode="json"),
        original_response=baseline.model_dump(mode="json"),
    )


async def _empty_api_key(request, executor, baseline):
    candidate = request.model_copy(deep=True)
    if request.auth and request.auth.type == AuthType.API_KEY_HEADER:
        header_name = request.auth.header_name or "X-API-Key"
        candidate.headers[header_name] = ""
    else:
        for key in list(candidate.query_params.keys()):
            if key.lower() in {"api_key", "token", "key", "access_token", "apikey"}:
                candidate.query_params[key] = ""
    result = await executor.execute(candidate)
    vulnerable = 200 <= result.status_code < 300
    return make_test_result(
        test_id="apikey_empty_002",
        test_name="Empty API Key",
        category="authentication",
        sub_category="api_key",
        severity=Severity.CRITICAL,
        status=TestStatus.VULNERABLE if vulnerable else TestStatus.SAFE,
        request=request,
        evidence="Empty API key was accepted" if vulnerable else "Empty API key was rejected",
        remediation="Reject empty credentials and validate non-empty API keys server-side.",
        cwe_id="CWE-306",
        owasp_ref="API2:2023",
        modified_request=candidate.model_dump(mode="json"),
        test_response=result.model_dump(mode="json"),
        original_response=baseline.model_dump(mode="json"),
    )


async def _malformed_api_key(request, executor, baseline):
    candidate = request.model_copy(deep=True)
    if request.auth and request.auth.type == AuthType.API_KEY_HEADER:
        header_name = request.auth.header_name or "X-API-Key"
        candidate.headers[header_name] = "INVALID"
    else:
        for key in list(candidate.query_params.keys()):
            if key.lower() in {"api_key", "token", "key", "access_token", "apikey"}:
                candidate.query_params[key] = "INVALID"
    result = await executor.execute(candidate)
    vulnerable = 200 <= result.status_code < 300
    return make_test_result(
        test_id="apikey_malformed_003",
        test_name="Malformed API Key",
        category="authentication",
        sub_category="api_key",
        severity=Severity.HIGH,
        status=TestStatus.VULNERABLE if vulnerable else TestStatus.SAFE,
        request=request,
        evidence="Malformed API key was accepted" if vulnerable else "Malformed API key was rejected",
        remediation="Validate API key format and entropy.",
        cwe_id="CWE-306",
        owasp_ref="API2:2023",
        modified_request=candidate.model_dump(mode="json"),
        test_response=result.model_dump(mode="json"),
        original_response=baseline.model_dump(mode="json"),
    )


def _api_key_in_url_detection(request):
    if request.auth and request.auth.type == AuthType.API_KEY_QUERY:
        return make_test_result(
            test_id="apikey_url_004",
            test_name="API Key in URL Detection",
            category="authentication",
            sub_category="api_key",
            severity=Severity.MEDIUM,
            status=TestStatus.SKIPPED,
            request=request,
            evidence="API key is present in the query string, which can leak through logs and browser history",
            remediation="Move the key to an Authorization or custom header.",
            cwe_id="CWE-598",
            owasp_ref="API2:2023",
        )
    return make_test_result(
        test_id="apikey_url_004",
        test_name="API Key in URL Detection",
        category="authentication",
        sub_category="api_key",
        severity=Severity.MEDIUM,
        status=TestStatus.SKIPPED,
        request=request,
        evidence="API key is present in a header; consider moving it away from the URL if supported",
        remediation="Keep API keys out of URLs to reduce leakage in logs and browser history.",
        cwe_id="CWE-598",
        owasp_ref="API2:2023",
    )


def _predictable_key_detection(request):
    key_value = request.auth.token if request.auth else None
    if not key_value:
        return None
    if key_value.isdigit() or len(key_value) < 16 or any(marker in key_value.lower() for marker in ["user_", "timestamp", "date"]):
        return make_test_result(
            test_id="apikey_predictable_005",
            test_name="Predictable API Key Detection",
            category="authentication",
            sub_category="api_key",
            severity=Severity.LOW,
            status=TestStatus.SKIPPED,
            request=request,
            evidence="API key may be predictable — recommend random 256-bit keys",
            remediation="Generate high-entropy, non-sequential API keys.",
            cwe_id="CWE-330",
            owasp_ref="API2:2023",
        )
    return make_test_result(
        test_id="apikey_predictable_005",
        test_name="Predictable API Key Detection",
        category="authentication",
        sub_category="api_key",
        severity=Severity.INFO,
        status=TestStatus.SAFE,
        request=request,
        evidence="API key does not appear obviously predictable",
        remediation="Keep API keys random and sufficiently long.",
        cwe_id="CWE-330",
        owasp_ref="API2:2023",
    )
