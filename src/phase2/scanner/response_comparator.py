"""Compare baseline and test responses for Phase 2 scans."""

from __future__ import annotations

from typing import Optional

from pydantic import BaseModel

from src.phase1.models.request import ExecutionResult


class ComparisonResult(BaseModel):
    is_suspicious: bool
    reason: str
    status_changed: bool
    body_changed: bool
    size_diff_bytes: int
    auth_error_in_test: bool


def compare(baseline: ExecutionResult, test: ExecutionResult) -> ComparisonResult:
    status_changed = baseline.status_code != test.status_code
    baseline_body = baseline.response_body or ""
    test_body = test.response_body or ""
    size_diff_bytes = abs(len(baseline_body.encode("utf-8")) - len(test_body.encode("utf-8")))
    body_changed = baseline_body.strip() != test_body.strip() and size_diff_bytes > 0
    auth_error_in_test = test.status_code in {401, 403}

    if test.status_code in {401, 403}:
        return ComparisonResult(
            is_suspicious=False,
            reason=f"Test response was denied with status {test.status_code}",
            status_changed=status_changed,
            body_changed=body_changed,
            size_diff_bytes=size_diff_bytes,
            auth_error_in_test=True,
        )

    if 200 <= test.status_code < 300 and 200 <= baseline.status_code < 300:
        return ComparisonResult(
            is_suspicious=True,
            reason="Test response stayed in the 2xx range like the baseline; auth bypass is plausible",
            status_changed=status_changed,
            body_changed=body_changed,
            size_diff_bytes=size_diff_bytes,
            auth_error_in_test=False,
        )

    if 200 <= test.status_code < 300 and baseline.status_code >= 400:
        return ComparisonResult(
            is_suspicious=True,
            reason="Test response succeeded while the baseline was denied",
            status_changed=status_changed,
            body_changed=body_changed,
            size_diff_bytes=size_diff_bytes,
            auth_error_in_test=False,
        )

    if body_changed and any(token in test_body.lower() for token in ["email", "token", "role", "user", "id"]):
        return ComparisonResult(
            is_suspicious=True,
            reason="Test response returned meaningfully different content containing likely user data",
            status_changed=status_changed,
            body_changed=body_changed,
            size_diff_bytes=size_diff_bytes,
            auth_error_in_test=False,
        )

    return ComparisonResult(
        is_suspicious=False,
        reason="Responses did not indicate an authentication bypass",
        status_changed=status_changed,
        body_changed=body_changed,
        size_diff_bytes=size_diff_bytes,
        auth_error_in_test=auth_error_in_test,
    )
