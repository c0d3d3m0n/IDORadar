"""Phase 2 scan runner."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Awaitable, Callable, List, Optional

from pydantic import BaseModel, Field

from src.phase1.models.request import AuthType, IDORequest, ExecutionResult
from src.phase2.executor.http_executor import HttpExecutor
from src.phase2.models.test_result import ScanResult, Severity, TestResult, TestStatus
from src.phase2.scanner.response_comparator import compare
from src.phase2.scanner.tests import api_key_tests, basic_auth_tests, jwt_attacks, session_tests


class RunnerConfig(BaseModel):
    max_concurrency: int = 5


async def run_auth_scan(request: IDORequest, executor: HttpExecutor, max_concurrency: int = 5) -> ScanResult:
    started_at = datetime.now(timezone.utc)
    baseline = await executor.execute(request)
    findings: List[TestResult] = []

    modules = []
    if _looks_like_jwt(request):
        modules.extend([jwt_attacks.run])
    if _looks_like_api_key(request):
        modules.extend([api_key_tests.run])
    if _looks_like_session(request):
        modules.extend([session_tests.run])
    if _looks_like_basic_auth(request):
        modules.extend([basic_auth_tests.run])

    if not modules:
        scan_result = ScanResult(
            scan_id="",
            workspace_id=request.workspace_id or "",
            request_id=request.id,
            started_at=started_at.isoformat(),
            finished_at=datetime.now(timezone.utc).isoformat(),
            findings=[],
            total_tests_run=0,
            vulnerable_count=0,
            safe_count=0,
            error_count=0,
        )
        return scan_result

    results = await _run_modules_concurrently(modules, request, executor, baseline, max_concurrency)
    findings.extend(results)

    vulnerable_count = sum(1 for finding in findings if finding.status == TestStatus.VULNERABLE)
    safe_count = sum(1 for finding in findings if finding.status == TestStatus.SAFE)
    error_count = sum(1 for finding in findings if finding.status == TestStatus.ERROR)

    return ScanResult(
        scan_id="",
        workspace_id=request.workspace_id or "",
        request_id=request.id,
        started_at=started_at.isoformat(),
        finished_at=datetime.now(timezone.utc).isoformat(),
        findings=findings,
        total_tests_run=len(findings),
        vulnerable_count=vulnerable_count,
        safe_count=safe_count,
        error_count=error_count,
    )


def _looks_like_jwt(request: IDORequest) -> bool:
    if request.auth and request.auth.type == AuthType.BEARER_JWT:
        return True
    auth_header = request.headers.get("Authorization", "")
    return auth_header.lower().startswith("bearer ") and auth_header.count(".") >= 2


def _looks_like_api_key(request: IDORequest) -> bool:
    if request.auth and request.auth.type in {AuthType.API_KEY_HEADER, AuthType.API_KEY_QUERY}:
        return True
    header_names = {key.lower() for key in request.headers}
    if header_names.intersection({"x-api-key", "x-auth-token", "x-access-token", "api-key", "apikey"}):
        return True
    return any(key.lower() in {"api_key", "token", "key", "access_token", "apikey"} for key in request.query_params)


def _looks_like_session(request: IDORequest) -> bool:
    if request.auth and request.auth.type == AuthType.COOKIE_SESSION:
        return True
    return bool(request.cookies) or "cookie" in {key.lower() for key in request.headers}


def _looks_like_basic_auth(request: IDORequest) -> bool:
    if request.auth and request.auth.type == AuthType.BASIC:
        return True
    auth_header = request.headers.get("Authorization", "")
    return auth_header.lower().startswith("basic ")


async def _run_modules_concurrently(modules, request, executor, baseline, max_concurrency):
    # Each module returns a list[TestResult]; run modules concurrently and flatten results.
    import asyncio

    semaphore = asyncio.Semaphore(max_concurrency)

    async def _invoke(module):
        async with semaphore:
            return await module(request, executor, baseline, max_concurrency=max_concurrency)

    module_results = await asyncio.gather(*[_invoke(module) for module in modules])
    flattened: List[TestResult] = []
    for module_result in module_results:
        flattened.extend(module_result)
    return flattened
