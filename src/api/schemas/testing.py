from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field

from src.models.models import TestStatus


class TestCampaignCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    description: Optional[str] = None


class TestCampaignResponse(BaseModel):
    id: int
    project_id: int
    name: str
    description: Optional[str]
    status: TestStatus
    total_tests: int
    completed_tests: int
    started_at: Optional[datetime]
    finished_at: Optional[datetime]
    created_at: datetime

    model_config = {"from_attributes": True}


class TestResultResponse(BaseModel):
    id: int
    campaign_id: int
    original_request_id: Optional[int]
    test_type: str
    source_role: str
    target_role: str
    modified_url: str
    modified_method: str
    original_status: Optional[int]
    modified_status: Optional[int]
    is_vulnerable: bool
    confidence_score: int
    analysis_notes: Optional[str]
    executed_at: datetime

    model_config = {"from_attributes": True}
