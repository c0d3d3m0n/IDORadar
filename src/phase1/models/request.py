"""Unified request and execution models for Phase 1."""

from __future__ import annotations

import uuid
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class HttpMethod(str, Enum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"
    OPTIONS = "OPTIONS"
    HEAD = "HEAD"


class AuthType(str, Enum):
    BEARER_JWT = "bearer_jwt"
    API_KEY_HEADER = "api_key_header"
    API_KEY_QUERY = "api_key_query"
    BASIC = "basic"
    COOKIE_SESSION = "cookie_session"
    OAUTH2 = "oauth2"
    NONE = "none"
    UNKNOWN = "unknown"


class DetectedAuth(BaseModel):
    type: AuthType = AuthType.NONE
    token: Optional[str] = None
    header_name: Optional[str] = None
    decoded_jwt: Optional[Dict[str, Any]] = None
    raw_value: Optional[str] = None


class IDORequest(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    method: HttpMethod
    url: str
    headers: Dict[str, str] = Field(default_factory=dict)
    query_params: Dict[str, str] = Field(default_factory=dict)
    body: Optional[Any] = None
    body_type: Optional[str] = None
    cookies: Dict[str, str] = Field(default_factory=dict)
    auth: Optional[DetectedAuth] = None
    resource_ids: List[str] = Field(default_factory=list)
    source: str = "manual"
    workspace_id: Optional[str] = None
    name: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ExecutionResult(BaseModel):
    request_id: str
    status_code: int = 0
    response_headers: Dict[str, str] = Field(default_factory=dict)
    response_body: str = ""
    response_time_ms: float = 0.0
    content_type: Optional[str] = None
    content_length: Optional[int] = None
    error: Optional[str] = None
    redirects: List[Dict[str, Any]] = Field(default_factory=list)
