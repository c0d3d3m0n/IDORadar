"""Raw HTTP paste parser for Phase 1."""

from __future__ import annotations

from typing import Dict, Optional
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from src.phase1.parsers.common import detect_body_type, finalize_request


def parse_raw_http(raw_http: str, *, workspace_id: Optional[str] = None, name: Optional[str] = None):
    raw_http = raw_http.replace("\r\n", "\n").strip()
    if not raw_http:
        raise ValueError("Raw HTTP request cannot be empty")

    head, _, body_text = raw_http.partition("\n\n")
    lines = [line for line in head.split("\n") if line.strip()]
    if not lines:
        raise ValueError("Invalid raw HTTP request")

    request_line = lines[0].strip()
    parts = request_line.split(maxsplit=2)
    if len(parts) == 3:
        method, path, _version = parts
    elif len(parts) == 2:
        method, path = parts
    else:
        raise ValueError("Invalid request line")

    headers = _parse_headers(lines[1:])
    cookies = _parse_cookies(headers.get("Cookie", ""))
    url = _build_full_url(path, headers)
    normalized_url, query_params = _split_url(url)
    body, body_type = detect_body_type(body_text, headers.get("Content-Type"))

    return finalize_request(
        method=method,
        url=normalized_url,
        headers=headers,
        query_params=query_params,
        body=body,
        body_type=body_type,
        cookies=cookies,
        source="burp_paste",
        name=name,
        workspace_id=workspace_id,
        metadata={"raw_http": raw_http},
    )


def _parse_headers(header_lines: list[str]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for line in header_lines:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip()] = value.strip()
    return headers


def _parse_cookies(cookie_header: str) -> Dict[str, str]:
    cookies: Dict[str, str] = {}
    for chunk in cookie_header.split(";"):
        if "=" not in chunk:
            continue
        key, value = chunk.split("=", 1)
        cookies[key.strip()] = value.strip()
    return cookies


def _build_full_url(path: str, headers: Dict[str, str]) -> str:
    if path.startswith("http://") or path.startswith("https://"):
        return path

    host = headers.get("Host") or headers.get("host")
    if not host:
        raise ValueError("Host header is required when request line is relative")

    if path.startswith("/"):
        relative = path
    else:
        relative = f"/{path}"

    scheme = "https" if headers.get("X-Forwarded-Proto", "").lower() == "https" else "http"
    return f"{scheme}://{host}{relative}"


def _split_url(url: str):
    parts = urlsplit(url)
    query_params = dict(parse_qsl(parts.query, keep_blank_values=True))
    normalized_url = urlunsplit((parts.scheme, parts.netloc, parts.path, "", parts.fragment))
    return normalized_url, query_params
