"""Burp JSON parser for Phase 1."""

from __future__ import annotations

import base64
import json
from typing import List, Optional

from src.phase1.parsers.raw_http import parse_raw_http


def parse_burp_json(json_text: str, *, workspace_id: Optional[str] = None) -> List[object]:
    items = json.loads(json_text)
    if not isinstance(items, list):
        raise ValueError("Burp JSON export must be a list")

    results = []
    for item in items:
        request_text = _decode_payload(item.get("request", ""))
        parsed = parse_raw_http(request_text, workspace_id=workspace_id)
        parsed.metadata.update(
            {
                "burp_item": item,
                "baseline_response": _decode_payload(item.get("response", "")),
            }
        )
        results.append(parsed)

    return results


def _decode_payload(value: object) -> str:
    if not value:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    if not isinstance(value, str):
        return str(value)
    try:
        decoded = base64.b64decode(value, validate=True)
        return decoded.decode("utf-8", errors="replace")
    except Exception:
        return value
