from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field

from src.models.models import AuthType


class AuthConfigCreate(BaseModel):
    role_name: str = Field(..., min_length=1, max_length=100)
    auth_type: AuthType
    token_value: str = Field(..., min_length=1)
    headers: Optional[dict] = None


class AuthConfigUpdate(BaseModel):
    role_name: Optional[str] = Field(None, max_length=100)
    auth_type: Optional[AuthType] = None
    token_value: Optional[str] = None
    headers: Optional[dict] = None
    is_active: Optional[bool] = None


class AuthConfigResponse(BaseModel):
    id: int
    project_id: int
    role_name: str
    auth_type: AuthType
    token_value: str
    headers: Optional[dict]
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}
