"""API schemas for Swagger/OpenAPI testing."""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class EnvironmentVariable(BaseModel):
    """Model for environment variable."""

    key: str = Field(..., description="Variable name")
    value: str = Field(..., description="Variable value")
    is_sensitive: bool = Field(default=False, description="Whether to encrypt the value")


class SwaggerUploadRequest(BaseModel):
    """Request model for uploading Swagger/OpenAPI specification."""

    project_id: int = Field(..., description="Project ID")
    spec_content: str = Field(..., description="OpenAPI/Swagger JSON or YAML content")
    spec_name: Optional[str] = Field(default=None, description="Name of the specification")


class SwaggerUploadResponse(BaseModel):
    """Response model for successful Swagger upload."""

    id: int
    project_id: int
    spec_name: str
    endpoints_count: int
    auth_schemes: List[str]
    created_at: str


class EndpointInfo(BaseModel):
    """Model for API endpoint information."""

    path: str
    method: str
    operationId: str
    summary: Optional[str] = None
    description: Optional[str] = None
    security_required: bool
    tags: List[str]
    deprecated: bool


class EndpointsListResponse(BaseModel):
    """Response model for list of endpoints."""

    total: int
    endpoints: List[EndpointInfo]


class EnvironmentVariablesRequest(BaseModel):
    """Request model for adding environment variables."""

    project_id: int = Field(..., description="Project ID")
    variables: List[EnvironmentVariable] = Field(
        ..., description="List of environment variables"
    )


class EnvironmentVariablesResponse(BaseModel):
    """Response model for environment variables."""

    project_id: int
    variables_count: int
    variables: List[Dict[str, Any]]


class TestPlan(BaseModel):
    """Model for test plan preview."""

    name: str
    endpoint: str
    method: str
    description: str
    test_type: str


class GenerateTestsRequest(BaseModel):
    """Request model for generating tests."""

    project_id: int = Field(..., description="Project ID")
    include_auth_tests: bool = Field(
        default=True, description="Include authentication tests"
    )
    include_idor_tests: bool = Field(default=True, description="Include IDOR tests")
    include_parameter_tests: bool = Field(
        default=True, description="Include parameter validation tests"
    )


class GenerateTestsResponse(BaseModel):
    """Response model for test generation."""

    project_id: int
    total_tests: int
    test_plans: List[TestPlan]
    generation_time: float


class TestCaseModel(BaseModel):
    """Model for a single test case."""

    name: str
    endpoint: str
    method: str
    headers: Dict[str, str]
    parameters: Dict[str, Any]
    body: Optional[Dict[str, Any]]
    expected_status: int


class ExecuteTestsRequest(BaseModel):
    """Request model for executing tests."""

    project_id: int = Field(..., description="Project ID")
    test_names: Optional[List[str]] = Field(
        default=None, description="Specific tests to run (empty = all tests)"
    )
    test_types: Optional[List[str]] = Field(
        default=None, description="Filter by test type (standard, auth, idor, etc.)"
    )


class TestResultModel(BaseModel):
    """Model for test result."""

    test_name: str
    endpoint: str
    method: str
    status: str  # passed, failed, error
    response_status: Optional[int]
    response_time: float
    error_message: Optional[str]


class ExecuteTestsResponse(BaseModel):
    """Response model for test execution."""

    project_id: int
    total_tests: int
    passed: int
    failed: int
    errors: int
    success_rate: str
    total_time: float
    results: List[TestResultModel]


class TestResultsRequest(BaseModel):
    """Request model for fetching test results."""

    project_id: int = Field(..., description="Project ID")
    test_id: Optional[str] = Field(default=None, description="Specific test execution ID")


class TestResultsResponse(BaseModel):
    """Response model for test results."""

    test_id: str
    project_id: int
    total_tests: int
    passed: int
    failed: int
    errors: int
    success_rate: str
    total_time: float
    html_report: Optional[str]
    json_results: Optional[Dict[str, Any]]
