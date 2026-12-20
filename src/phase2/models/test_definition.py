"""Validated schema for declarative passive-scan checks."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field

from src.phase2.models.test_result import Severity


class ApplicabilityRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    auth_type: Optional[str] = None
    auth_type_in: Optional[List[str]] = None
    has_body: Optional[bool] = None
    has_resource_ids: Optional[bool] = None
    has_baseline_response: Optional[bool] = None
    jwt_claim_present: Optional[str] = None
    method_in: Optional[List[str]] = None


class AnalysisSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    strategy: str
    params: Dict[str, Any] = Field(default_factory=dict)


class TestDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")
    name: str
    category: str
    sub_category: str
    applies_when: ApplicabilityRule = Field(default_factory=ApplicabilityRule)
    analysis: AnalysisSpec
    base_severity: Severity
    cwe_id: Optional[str] = None
    owasp_ref: Optional[str] = None
    remediation: str
    enabled: bool = True
    version: int = Field(default=1, ge=1)
