"""Workspace persistence models for Phase 1."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from src.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def generate_uuid() -> str:
    return str(uuid.uuid4())


class Workspace(Base):
    __tablename__ = "workspaces"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    name = Column(String(255), nullable=False)
    owner_user_id = Column(String(36), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    target_base_url = Column(String(1000), nullable=True)
    description = Column(Text, nullable=True)

    requests = relationship(
        "SavedRequest",
        back_populates="workspace",
        cascade="all, delete-orphan",
        order_by="SavedRequest.created_at",
    )


class SavedRequest(Base):
    __tablename__ = "saved_requests"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    workspace_id = Column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name = Column(String(255), nullable=True)
    method = Column(String(16), nullable=False)
    url = Column(String(2000), nullable=False)
    headers = Column(JSON, nullable=False, default=dict)
    query_params = Column(JSON, nullable=False, default=dict)
    body = Column(Text, nullable=True)
    body_type = Column(String(32), nullable=True)
    cookies = Column(JSON, nullable=False, default=dict)
    auth_detected = Column(JSON, nullable=True)
    source = Column(String(32), nullable=False, default="manual")
    resource_ids = Column(JSON, nullable=False, default=list)
    request_metadata = Column("metadata", JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    workspace = relationship("Workspace", back_populates="requests")
    execution_logs = relationship(
        "ExecutionLog",
        back_populates="saved_request",
        cascade="all, delete-orphan",
    )


class ExecutionLog(Base):
    __tablename__ = "execution_logs"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    request_id = Column(
        String(36), ForeignKey("saved_requests.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status_code = Column(Integer, nullable=True)
    response_headers = Column(JSON, nullable=False, default=dict)
    response_body = Column(Text, nullable=True)
    response_time_ms = Column(Integer, nullable=False, default=0)
    error = Column(Text, nullable=True)
    redirects = Column(JSON, nullable=False, default=list)
    executed_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    saved_request = relationship("SavedRequest", back_populates="execution_logs")
