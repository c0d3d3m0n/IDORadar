"""Shared helpers for Phase 1 parsers."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from src.phase1.detectors.auth_scheme import detect_auth_scheme
from src.phase1.models.request import IDORequest, HttpMethod


RESOURCE_ID_PATTERN = re.compile(
    r"(?:(?<=/)|^)([0-9]{2,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?=/|$)",
    re.IGNORECASE,
)


def extract_resource_ids(text: str) -> List[str]:
    return list(dict.fromkeys(RESOURCE_ID_PATTERN.findall(text)))


def normalize_url(url: str) -> Tuple[str, Dict[str, str]]:
    parts = urlsplit(url)
    query_params = dict(parse_qsl(parts.query, keep_blank_values=True))
    normalized_url = urlunsplit((parts.scheme, parts.netloc, parts.path, "", parts.fragment))
    return normalized_url, query_params


def detect_body_type(body_text: str, content_type: Optional[str]) -> Tuple[Optional[Any], Optional[str]]:
    if not body_text:
        return None, None

    normalized_content_type = (content_type or "").lower()
    stripped = body_text.strip()

    if "application/json" in normalized_content_type:
        try:
            return json.loads(body_text), "json"
        except Exception:
            return body_text, "raw"

    if "application/x-www-form-urlencoded" in normalized_content_type:
        return dict(parse_qsl(body_text, keep_blank_values=True)), "form"

    try:
        return json.loads(body_text), "json"
    except Exception:
        pass

    if "=" in stripped and "&" in stripped:
        return dict(parse_qsl(body_text, keep_blank_values=True)), "form"

    return body_text, "raw"


def finalize_request(
    *,
    method: str,
    url: str,
    headers: Dict[str, str],
    query_params: Dict[str, str],
    body: Optional[Any],
    body_type: Optional[str],
    cookies: Dict[str, str],
    source: str,
    name: Optional[str] = None,
    workspace_id: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> IDORequest:
    auth = detect_auth_scheme(headers, query_params)
    resource_ids = extract_resource_ids(url)
    for value in query_params.values():
        resource_ids.extend(extract_resource_ids(str(value)))

    return IDORequest(
        method=HttpMethod[method.upper()],
        url=url,
        headers=headers,
        query_params=query_params,
        body=body,
        body_type=body_type,
        cookies=cookies,
        auth=auth,
        resource_ids=list(dict.fromkeys(resource_ids)),
        source=source,
        workspace_id=workspace_id,
        name=name,
        metadata=metadata or {},
    )
