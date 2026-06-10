"""Async HTTP executor for Phase 1."""

from __future__ import annotations

import json
import logging
import time
from typing import Any, Dict, List, Optional

import httpx

from src.phase1.models.request import ExecutionResult, IDORequest

logger = logging.getLogger(__name__)


async def execute(
    request: IDORequest,
    timeout_seconds: int = 15,
    verify_ssl: bool = False,
    user_agent: str = "IDORadar/1.0 Security Scanner",
) -> ExecutionResult:
    start = time.perf_counter()
    headers = dict(request.headers)
    if not any(key.lower() == "user-agent" for key in headers):
        headers["User-Agent"] = user_agent

    cookies = dict(request.cookies)

    try:
        async with httpx.AsyncClient(
            timeout=timeout_seconds,
            follow_redirects=False,
            verify=verify_ssl,
            cookies=cookies,
        ) as client:
            response = await client.request(
                method=request.method.value,
                url=request.url,
                params=request.query_params or None,
                headers=headers,
                content=_build_content(request),
            )

        response_time_ms = (time.perf_counter() - start) * 1000.0
        if 300 <= response.status_code < 400:
            logger.info("Redirect received for %s -> %s", request.url, response.headers.get("location"))

        return ExecutionResult(
            request_id=request.id,
            status_code=response.status_code,
            response_headers=dict(response.headers),
            response_body=response.text,
            response_time_ms=response_time_ms,
            content_type=response.headers.get("content-type"),
            content_length=_safe_int(response.headers.get("content-length")),
            redirects=_format_redirects(response.history),
        )
    except httpx.TimeoutException as exc:
        return _error_result(request.id, start, f"timeout: {exc}")
    except httpx.ConnectError as exc:
        return _error_result(request.id, start, f"connection_error: {exc}")
    except httpx.SSLError as exc:
        return _error_result(request.id, start, f"ssl_error: {exc}")
    except httpx.RequestError as exc:
        return _error_result(request.id, start, f"request_error: {exc}")
    except Exception as exc:
        return _error_result(request.id, start, f"unexpected_error: {exc}")


def _build_content(request: IDORequest) -> Any:
    if request.body is None:
        return None
    if request.body_type == "json" and not isinstance(request.body, str):
        return json.dumps(request.body).encode("utf-8")
    if request.body_type == "form" and isinstance(request.body, dict):
        return request.body
    if isinstance(request.body, str):
        return request.body.encode("utf-8")
    return request.body


def _safe_int(value: Optional[str]) -> Optional[int]:
    try:
        return int(value) if value is not None else None
    except Exception:
        return None


def _format_redirects(history: List[httpx.Response]) -> List[Dict[str, Any]]:
    redirects: List[Dict[str, Any]] = []
    for response in history:
        redirects.append(
            {
                "status_code": response.status_code,
                "location": response.headers.get("location"),
                "url": str(response.url),
            }
        )
    return redirects


def _error_result(request_id: str, start: float, error: str) -> ExecutionResult:
    return ExecutionResult(
        request_id=request_id,
        response_time_ms=(time.perf_counter() - start) * 1000.0,
        error=error,
    )
