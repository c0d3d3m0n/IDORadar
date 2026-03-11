from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field

from src.models.models import HTTPMethod, AuthType


class CapturedRequestCreate(BaseModel):
    method: HTTPMethod
    url: str = Field(..., max_length=2000)
    path: str = Field(..., max_length=1000)
    query_params: Optional[dict] = None
    request_headers: Optional[dict] = None
    request_body: Optional[str] = None
    response_status: Optional[int] = None
    response_headers: Optional[dict] = None
    response_body: Optional[str] = None
    tags: Optional[list[str]] = None


class CapturedRequestResponse(BaseModel):
    id: int
    project_id: int
    method: HTTPMethod
    url: str
    path: str
    query_params: Optional[dict]
    request_headers: Optional[dict]
    request_body: Optional[str]
    response_status: Optional[int]
    response_headers: Optional[dict]
    response_body: Optional[str]
    auth_type_detected: Optional[AuthType]
    is_sensitive: bool
    tags: Optional[list]
    captured_at: datetime

    model_config = {"from_attributes": True}


class CapturedRequestBulk(BaseModel):
    requests: list[CapturedRequestCreate]
