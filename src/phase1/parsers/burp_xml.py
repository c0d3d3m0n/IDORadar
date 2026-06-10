"""Burp Suite XML parser for Phase 1."""

from __future__ import annotations

import base64
from typing import List, Optional
from xml.etree import ElementTree as ET

from src.phase1.parsers.raw_http import parse_raw_http


def parse_burp_xml(xml_text: str, *, workspace_id: Optional[str] = None) -> List[object]:
    root = ET.fromstring(xml_text)
    results = []
    for item in root.findall(".//item"):
        request_text = _decode_payload(item.findtext("request"))
        response_text = _decode_payload(item.findtext("response"))
        host = item.findtext("host") or ""
        port = item.findtext("port") or ""
        protocol = item.findtext("protocol") or "http"

        parsed = parse_raw_http(request_text, workspace_id=workspace_id)
        if host and "Host" not in parsed.headers:
            parsed.headers["Host"] = f"{host}:{port}" if port and port not in ("80", "443") else host
        if parsed.url.startswith("http://") and protocol == "https":
            parsed.url = parsed.url.replace("http://", "https://", 1)

        parsed.metadata.update(
            {
                "burp_host": host,
                "burp_port": port,
                "burp_protocol": protocol,
                "baseline_response": response_text,
            }
        )
        results.append(parsed)

    return results


def _decode_payload(value: Optional[str]) -> str:
    if not value:
        return ""
    try:
        decoded = base64.b64decode(value, validate=True)
        return decoded.decode("utf-8", errors="replace")
    except Exception:
        return value
