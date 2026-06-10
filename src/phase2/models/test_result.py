"""Phase 2 test result models."""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class TestStatus(str, Enum):
    VULNERABLE = "vulnerable"
    SAFE = "safe"
    ERROR = "error"
    SKIPPED = "skipped"


class TestResult(BaseModel):
    test_id: str
    test_name: str
    category: str
    sub_category: str
    severity: Severity
    status: TestStatus
    original_request: Dict[str, Any]
    modified_request: Optional[Dict[str, Any]] = None
    original_response: Optional[Dict[str, Any]] = None
    test_response: Optional[Dict[str, Any]] = None
    evidence: str
    remediation: str
    cwe_id: Optional[str] = None
    owasp_ref: Optional[str] = None


class ScanResult(BaseModel):
    scan_id: str
    workspace_id: str
    request_id: str
    started_at: str
    finished_at: Optional[str] = None
    findings: List[TestResult] = Field(default_factory=list)
    total_tests_run: int = 0
    vulnerable_count: int = 0
    safe_count: int = 0
    error_count: int = 0
