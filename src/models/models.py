import enum
from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    DateTime,
    Boolean,
    Enum,
    ForeignKey,
    JSON,
    Index,
)
from sqlalchemy.orm import relationship

from src.core.database import Base


# ── Enums ──────────────────────────────────────────────────────────────────


class HTTPMethod(str, enum.Enum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"
    OPTIONS = "OPTIONS"
    HEAD = "HEAD"


class AuthType(str, enum.Enum):
    JWT = "jwt"
    SESSION_COOKIE = "session_cookie"
    API_KEY = "api_key"
    OAUTH = "oauth"
    BASIC = "basic"
    UNKNOWN = "unknown"


class VulnerabilityType(str, enum.Enum):
    IDOR = "idor"
    HORIZONTAL_PRIVILEGE_ESCALATION = "horizontal_privilege_escalation"
    VERTICAL_PRIVILEGE_ESCALATION = "vertical_privilege_escalation"
    MISSING_ACCESS_CONTROL = "missing_access_control"
    IMPROPER_OBJECT_AUTHORIZATION = "improper_object_authorization"


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class TestStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class VulnerabilityStatus(str, enum.Enum):
    NEW = "new"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    FIXED = "fixed"
    IGNORED = "ignored"


def utcnow():
    return datetime.now(timezone.utc)


# ── Models ─────────────────────────────────────────────────────────────────


class User(Base):
    """Platform users (security analysts)."""

    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    projects = relationship("Project", back_populates="owner")


class Project(Base):
    """A scanning project / target application."""

    __tablename__ = "projects"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    base_url = Column(String(500), nullable=False)
    owner_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    owner = relationship("User", back_populates="projects")
    auth_configs = relationship("AuthConfig", back_populates="project", cascade="all, delete-orphan")
    captured_requests = relationship("CapturedRequest", back_populates="project", cascade="all, delete-orphan")
    test_campaigns = relationship("TestCampaign", back_populates="project", cascade="all, delete-orphan")


class AuthConfig(Base):
    """Authentication configuration for a target user role."""

    __tablename__ = "auth_configs"

    id = Column(Integer, primary_key=True, index=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False)
    role_name = Column(String(100), nullable=False)  # e.g. "admin", "user", "guest"
    auth_type = Column(Enum(AuthType), nullable=False)
    token_value = Column(Text, nullable=False)  # The actual token / cookie / key
    headers = Column(JSON, nullable=True)  # Extra headers to include
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    project = relationship("Project", back_populates="auth_configs")

    __table_args__ = (
        Index("ix_auth_configs_project_role", "project_id", "role_name"),
    )


class CapturedRequest(Base):
    """A captured API request/response pair."""

    __tablename__ = "captured_requests"

    id = Column(Integer, primary_key=True, index=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False)
    method = Column(Enum(HTTPMethod), nullable=False)
    url = Column(String(2000), nullable=False)
    path = Column(String(1000), nullable=False)
    query_params = Column(JSON, nullable=True)
    request_headers = Column(JSON, nullable=True)
    request_body = Column(Text, nullable=True)
    response_status = Column(Integer, nullable=True)
    response_headers = Column(JSON, nullable=True)
    response_body = Column(Text, nullable=True)
    auth_type_detected = Column(Enum(AuthType), nullable=True)
    is_sensitive = Column(Boolean, default=False)
    tags = Column(JSON, nullable=True)
    captured_at = Column(DateTime(timezone=True), default=utcnow)

    project = relationship("Project", back_populates="captured_requests")

    __table_args__ = (
        Index("ix_captured_requests_project_path", "project_id", "path"),
    )


class TestCampaign(Base):
    """A test run that groups multiple authorization tests."""

    __tablename__ = "test_campaigns"

    id = Column(Integer, primary_key=True, index=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False)
    name = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    status = Column(Enum(TestStatus), default=TestStatus.PENDING, nullable=False)
    total_tests = Column(Integer, default=0)
    completed_tests = Column(Integer, default=0)
    started_at = Column(DateTime(timezone=True), nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    project = relationship("Project", back_populates="test_campaigns")
    test_results = relationship("TestResult", back_populates="campaign", cascade="all, delete-orphan")
    vulnerabilities = relationship("Vulnerability", back_populates="campaign", cascade="all, delete-orphan")


class TestResult(Base):
    """Individual test execution result."""

    __tablename__ = "test_results"

    id = Column(Integer, primary_key=True, index=True)
    campaign_id = Column(Integer, ForeignKey("test_campaigns.id"), nullable=False)
    original_request_id = Column(Integer, ForeignKey("captured_requests.id"), nullable=True)

    # What was tested
    test_type = Column(String(100), nullable=False)  # e.g. "idor", "horizontal_escalation"
    source_role = Column(String(100), nullable=False)  # Role that owns the resource
    target_role = Column(String(100), nullable=False)  # Role attempting access

    # Modified request details
    modified_url = Column(String(2000), nullable=False)
    modified_method = Column(Enum(HTTPMethod), nullable=False)
    modified_headers = Column(JSON, nullable=True)
    modified_body = Column(Text, nullable=True)

    # Response details
    original_status = Column(Integer, nullable=True)
    modified_status = Column(Integer, nullable=True)
    original_response_body = Column(Text, nullable=True)
    modified_response_body = Column(Text, nullable=True)

    # Analysis
    is_vulnerable = Column(Boolean, default=False)
    confidence_score = Column(Integer, default=0)  # 0-100
    analysis_notes = Column(Text, nullable=True)

    executed_at = Column(DateTime(timezone=True), default=utcnow)

    campaign = relationship("TestCampaign", back_populates="test_results")
    original_request = relationship("CapturedRequest")


class Vulnerability(Base):
    """A detected vulnerability."""

    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    campaign_id = Column(Integer, ForeignKey("test_campaigns.id"), nullable=False)
    test_result_id = Column(Integer, ForeignKey("test_results.id"), nullable=True)

    vulnerability_type = Column(Enum(VulnerabilityType), nullable=False)
    severity = Column(Enum(Severity), nullable=False)
    status = Column(Enum(VulnerabilityStatus), default=VulnerabilityStatus.NEW, nullable=False)

    endpoint = Column(String(2000), nullable=False)
    method = Column(Enum(HTTPMethod), nullable=False)
    parameter = Column(String(500), nullable=True)

    title = Column(String(500), nullable=False)
    description = Column(Text, nullable=False)
    reproduction_steps = Column(Text, nullable=True)
    evidence = Column(JSON, nullable=True)  # Store request/response snippets

    detected_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    campaign = relationship("TestCampaign", back_populates="vulnerabilities")
    test_result = relationship("TestResult")

    __table_args__ = (
        Index("ix_vulnerabilities_severity", "severity"),
        Index("ix_vulnerabilities_type", "vulnerability_type"),
        Index("ix_vulnerabilities_status", "status"),
    )


class SwaggerProject(Base):
    """Uploaded OpenAPI/Swagger specification for a project."""

    __tablename__ = "swagger_projects"

    id = Column(Integer, primary_key=True, index=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False)
    spec_name = Column(String(255), nullable=False)
    spec_content = Column(Text, nullable=False)  # JSON/YAML content
    endpoints_count = Column(Integer, default=0)
    auth_schemes = Column(JSON, nullable=True)  # List of auth schemes
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    project = relationship("Project")

    __table_args__ = (
        Index("ix_swagger_projects_project_id", "project_id"),
    )


class EnvironmentVariable(Base):
    """Environment variables for test execution."""

    __tablename__ = "environment_variables"

    id = Column(Integer, primary_key=True, index=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False)
    key = Column(String(255), nullable=False)
    value = Column(Text, nullable=False)  # Encrypted if sensitive
    is_sensitive = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    project = relationship("Project")

    __table_args__ = (
        Index("ix_env_vars_project_key", "project_id", "key"),
    )


class SwaggerTestExecution(Base):
    """Record of a swagger-based test execution."""

    __tablename__ = "swagger_test_executions"

    id = Column(Integer, primary_key=True, index=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False)
    session_id = Column(String(100), nullable=False, unique=True, index=True)
    total_tests = Column(Integer, default=0)
    passed_tests = Column(Integer, default=0)
    failed_tests = Column(Integer, default=0)
    error_tests = Column(Integer, default=0)
    execution_time = Column(Integer, nullable=False)  # seconds
    html_report = Column(Text, nullable=True)
    json_results = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    project = relationship("Project")

    __table_args__ = (
        Index("ix_swagger_executions_project_id", "project_id"),
    )
