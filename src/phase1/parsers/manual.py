"""Manual request builder parser for Phase 1."""

from __future__ import annotations

from typing import Any, Dict

from src.phase1.models.request import IDORequest, HttpMethod
from src.phase1.parsers.common import detect_body_type, finalize_request


class ManualRequestInput(IDORequest):
    """Payload accepted by the manual request builder."""


def parse_manual_request(payload: Dict[str, Any] | ManualRequestInput) -> IDORequest:
    request = payload if isinstance(payload, ManualRequestInput) else ManualRequestInput.model_validate(payload)
    headers = dict(request.headers)
    query_params = dict(request.query_params)
    body = request.body
    body_type = request.body_type

    if body is not None and body_type is None and isinstance(body, str):
        body, body_type = detect_body_type(body, headers.get("Content-Type"))

    return finalize_request(
        method=request.method.value if isinstance(request.method, HttpMethod) else str(request.method),
        url=request.url,
        headers=headers,
        query_params=query_params,
        body=body,
        body_type=body_type,
        cookies=dict(request.cookies),
        source=request.source or "manual",
        name=request.name,
        workspace_id=request.workspace_id,
        metadata=dict(request.metadata),
    )
