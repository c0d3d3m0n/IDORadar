"""SQLAlchemy models for Phase 2 scans."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Text, JSON
from sqlalchemy.orm import relationship

from src.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def generate_uuid() -> str:
    return str(uuid.uuid4())


class AuthScan(Base):
    __tablename__ = "auth_scans"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    workspace_id = Column(String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True)
    request_id = Column(String(36), ForeignKey("saved_requests.id", ondelete="CASCADE"), nullable=False, index=True)
    status = Column(String(32), nullable=False, default="running")
    started_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    finished_at = Column(DateTime(timezone=True), nullable=True)
    total_tests_run = Column(Integer, default=0, nullable=False)
    vulnerable_count = Column(Integer, default=0, nullable=False)
    safe_count = Column(Integer, default=0, nullable=False)
    error_count = Column(Integer, default=0, nullable=False)

    findings = relationship("AuthScanFinding", back_populates="scan", cascade="all, delete-orphan")


class AuthScanFinding(Base):
    __tablename__ = "auth_scan_findings"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    scan_id = Column(String(36), ForeignKey("auth_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    test_id = Column(String(100), nullable=False)
    test_name = Column(String(255), nullable=False)
    category = Column(String(64), nullable=False)
    sub_category = Column(String(64), nullable=False)
    severity = Column(String(32), nullable=False)
    status = Column(String(32), nullable=False)
    original_request = Column(JSON, nullable=False)
    modified_request = Column(JSON, nullable=True)
    original_response = Column(JSON, nullable=True)
    test_response = Column(JSON, nullable=True)
    evidence = Column(Text, nullable=False)
    remediation = Column(Text, nullable=False)
    cwe_id = Column(String(32), nullable=True)
    owasp_ref = Column(String(32), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan = relationship("AuthScan", back_populates="findings")
