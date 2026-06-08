"""API routes for Swagger/OpenAPI testing."""

import json
import logging
import time
import uuid
from typing import Dict, Optional

from fastapi import APIRouter, Depends, File, HTTPException, status, UploadFile
from sqlalchemy.orm import Session

from src.api.deps import get_current_user
from src.api.schemas.swagger_test import (
    EnvironmentVariablesRequest,
    EnvironmentVariablesResponse,
    EndpointsListResponse,
    EndpointInfo,
    ExecuteTestsRequest,
    ExecuteTestsResponse,
    GenerateTestsRequest,
    GenerateTestsResponse,
    SwaggerUploadRequest,
    SwaggerUploadResponse,
    TestResultModel,
    TestPlan,
)
from src.core.database import get_db
from src.models.models import Project, User
from src.modules.swagger_parser import SwaggerParser
from src.modules.env_manager import EnvironmentManager
from src.modules.test_generator import TestGenerator
from src.modules.test_executor import TestExecutor

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/swagger", tags=["Swagger Testing"])

# In-memory storage for active test sessions
# In production, use database or cache
test_sessions: Dict[str, dict] = {}
env_managers: Dict[int, EnvironmentManager] = {}
swagger_specs: Dict[int, dict] = {}


def _get_current_swagger_spec(project_id: int, project: Project) -> Optional[dict]:
    """Return the cached swagger spec only if it belongs to the current project row."""
    spec_entry = swagger_specs.get(project_id)
    if not spec_entry:
        return None

    project_created_at = spec_entry.get("project_created_at")
    current_created_at = project.created_at.timestamp() if project.created_at else None
    if project_created_at != current_created_at:
        swagger_specs.pop(project_id, None)
        return None

    return spec_entry


@router.post("/upload", response_model=SwaggerUploadResponse)
async def upload_swagger(
    payload: SwaggerUploadRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Upload and parse OpenAPI/Swagger specification.

    Args:
        payload: Upload request with spec content
        db: Database session
        current_user: Current authenticated user

    Returns:
        Upload response with endpoint information
    """
    try:
        # Verify project ownership
        project = (
            db.query(Project)
            .filter(Project.id == payload.project_id, Project.owner_id == current_user.id)
            .first()
        )

        if not project:
            raise HTTPException(status_code=404, detail="Project not found")

        # Parse specification
        parser = SwaggerParser()
        spec = parser.parse_swagger_json(payload.spec_content)

        # Extract endpoints
        endpoints = parser.extract_endpoints()
        auth_schemes = list(parser.extract_auth_schemes().keys())

        # Store in memory (in production, save to database)
        swagger_specs[payload.project_id] = {
            "spec": spec,
            "parser": parser,
            "endpoints": endpoints,
            "uploaded_at": time.time(),
            "project_created_at": project.created_at.timestamp() if project.created_at else None,
        }

        logger.info(
            f"Uploaded swagger spec for project {payload.project_id}: "
            f"{len(endpoints)} endpoints"
        )

        return SwaggerUploadResponse(
            id=payload.project_id,
            project_id=payload.project_id,
            spec_name=payload.spec_name or parser.get_summary()["title"],
            endpoints_count=len(endpoints),
            auth_schemes=auth_schemes,
            created_at=time.strftime("%Y-%m-%d %H:%M:%S"),
        )

    except ValueError as e:
        logger.error(f"Failed to parse swagger spec: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid Swagger/OpenAPI specification: {str(e)}",
        )
    except Exception as e:
        logger.error(f"Error uploading swagger spec: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to upload specification",
        )


@router.get("/endpoints/{project_id}", response_model=EndpointsListResponse)
def get_endpoints(
    project_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Get extracted endpoints from uploaded specification.

    Args:
        project_id: Project ID
        db: Database session
        current_user: Current authenticated user

    Returns:
        List of endpoints
    """
    # Verify project ownership
    project = (
        db.query(Project)
        .filter(Project.id == project_id, Project.owner_id == current_user.id)
        .first()
    )

    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    # Check if spec exists for this specific project row
    spec_entry = _get_current_swagger_spec(project_id, project)
    if not spec_entry:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Swagger specification not found for this project. Upload first.",
        )

    endpoints = spec_entry["endpoints"]

    endpoint_infos = [
        EndpointInfo(
            path=ep["path"],
            method=ep["method"],
            operationId=ep["operationId"],
            summary=ep.get("summary"),
            description=ep.get("description"),
            security_required=bool(ep.get("security", [])),
            tags=ep.get("tags", []),
            deprecated=ep.get("deprecated", False),
        )
        for ep in endpoints
    ]

    return EndpointsListResponse(
        total=len(endpoint_infos),
        endpoints=endpoint_infos,
    )


@router.post("/env-variables", response_model=EnvironmentVariablesResponse)
def set_environment_variables(
    payload: EnvironmentVariablesRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Add or update environment variables for test execution.

    Args:
        payload: Environment variables to set
        db: Database session
        current_user: Current authenticated user

    Returns:
        Updated environment variables
    """
    # Verify project ownership
    project = (
        db.query(Project)
        .filter(Project.id == payload.project_id, Project.owner_id == current_user.id)
        .first()
    )

    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    # Initialize or get existing manager
    if payload.project_id not in env_managers:
        env_managers[payload.project_id] = EnvironmentManager()

    manager = env_managers[payload.project_id]

    # Add variables
    for var in payload.variables:
        manager.add_variable(var.key, var.value, var.is_sensitive)
        logger.info(
            f"Added environment variable '{var.key}' for project {payload.project_id}"
        )

    # Build variables list (as dicts) for response
    exported = manager.export_variables(include_values=True)
    variables_list = [
        {"key": k, "value": exported[k].get("value"), "is_sensitive": exported[k].get("sensitive", False)}
        for k in exported
    ]

    return EnvironmentVariablesResponse(
        project_id=payload.project_id,
        variables_count=len(manager.variables),
        variables=variables_list,
    )


@router.post("/generate-tests", response_model=GenerateTestsResponse)
def generate_tests(
    payload: GenerateTestsRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Generate test cases from uploaded specification.

    Args:
        payload: Test generation options
        db: Database session
        current_user: Current authenticated user

    Returns:
        Generated test plan
    """
    # Verify project ownership
    project = (
        db.query(Project)
        .filter(Project.id == payload.project_id, Project.owner_id == current_user.id)
        .first()
    )

    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    # Check if spec exists for this specific project row
    spec_entry = _get_current_swagger_spec(payload.project_id, project)
    if not spec_entry:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Swagger specification not found. Upload first.",
        )

    try:
        start_time = time.time()

        parser = swagger_specs[payload.project_id]["parser"]
        generator = TestGenerator(parser)

        # Generate tests based on options
        if payload.include_auth_tests:
            logger.info("Including authentication tests")

        if payload.include_idor_tests:
            logger.info("Including IDOR tests")

        if payload.include_parameter_tests:
            logger.info("Including parameter tests")

        test_cases = generator.generate_test_suite()
        generation_time = time.time() - start_time

        # Store generator for later execution and mark generation time
        swagger_specs[payload.project_id]["generator"] = generator
        swagger_specs[payload.project_id]["generated_at"] = time.time()

        # Convert to test plans
        test_plans = [
            TestPlan(
                name=tc.name,
                endpoint=tc.endpoint,
                method=tc.method,
                description=tc.description,
                test_type=tc.test_type,
            )
            for tc in test_cases
        ]

        logger.info(
            f"Generated {len(test_cases)} tests for project {payload.project_id} "
            f"in {generation_time:.2f}s"
        )

        return GenerateTestsResponse(
            project_id=payload.project_id,
            total_tests=len(test_cases),
            test_plans=test_plans,
            generation_time=generation_time,
        )

    except Exception as e:
        logger.error(f"Error generating tests: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to generate tests",
        )


@router.post("/execute-tests", response_model=ExecuteTestsResponse)
async def execute_tests(
    payload: ExecuteTestsRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Execute generated test cases.

    Args:
        payload: Test execution options
        db: Database session
        current_user: Current authenticated user

    Returns:
        Test execution results
    """
    # Verify project ownership
    project = (
        db.query(Project)
        .filter(Project.id == payload.project_id, Project.owner_id == current_user.id)
        .first()
    )

    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    # Check prerequisites (spec must be uploaded for this specific project row)
    spec_entry = _get_current_swagger_spec(payload.project_id, project)
    if not spec_entry:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Swagger specification not found. Upload first.",
        )
    # Ensure tests were generated after the project was created
    if not spec_entry.get("generator") or spec_entry.get("generated_at", 0) < project.created_at.timestamp():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Tests not generated. Generate tests first.",
        )

    try:
        start_time = time.time()

        # Get generator and test cases
        generator = swagger_specs[payload.project_id].get("generator")
        if not generator:
            raise ValueError("Tests not generated")

        test_cases = generator.test_cases

        # Filter by test names if specified
        if payload.test_names:
            test_cases = [tc for tc in test_cases if tc.name in payload.test_names]

        # Filter by test types if specified
        if payload.test_types:
            test_cases = [tc for tc in test_cases if tc.test_type in payload.test_types]

        # Get environment manager
        env_manager = env_managers.get(payload.project_id)

        # Get base URL from spec
        spec = swagger_specs[payload.project_id]["spec"]
        servers = spec.get("servers", [])
        base_url = (
            servers[0]["url"]
            if servers
            else project.base_url or "http://localhost:8000"
        )

        # Execute tests
        executor = TestExecutor(
            base_url=base_url,
            env_manager=env_manager,
            timeout=10.0,
            max_concurrent=5,
        )

        results = await executor.execute_test_suite(test_cases)
        execution_time = time.time() - start_time

        # Convert results
        result_models = [
            TestResultModel(
                test_name=r.test_case.name,
                endpoint=r.test_case.endpoint,
                method=r.test_case.method,
                status=r.status,
                response_status=r.response_status,
                response_time=r.response_time,
                error_message=r.error_message,
            )
            for r in results
        ]

        summary = executor.get_results_summary()

        # Store results
        session_id = str(uuid.uuid4())
        test_sessions[session_id] = {
            "project_id": payload.project_id,
            "executed_at": time.time(),
            "results": results,
            "execution_time": execution_time,
        }

        logger.info(
            f"Executed {len(results)} tests for project {payload.project_id} "
            f"in {execution_time:.2f}s"
        )

        return ExecuteTestsResponse(
            project_id=payload.project_id,
            total_tests=int(summary["total_tests"]),
            passed=int(summary["passed"]),
            failed=int(summary["failed"]),
            errors=int(summary["errors"]),
            success_rate=summary["success_rate"],
            total_time=execution_time,
            results=result_models,
        )

    except Exception as e:
        logger.error(f"Error executing tests: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to execute tests: {str(e)}",
        )


@router.get("/test-results/{session_id}")
def get_test_results(
    session_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Get test results and reports.

    Args:
        session_id: Test session ID
        db: Database session
        current_user: Current authenticated user

    Returns:
        Test results and HTML report
    """
    if session_id not in test_sessions:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Test session not found",
        )

    session = test_sessions[session_id]

    # Verify ownership
    project = (
        db.query(Project)
        .filter(
            Project.id == session["project_id"],
            Project.owner_id == current_user.id,
        )
        .first()
    )

    if not project:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied",
        )

    results = session["results"]
    executor = TestExecutor(
        base_url="http://localhost:8000",
        timeout=10.0,
    )
    executor.results = results

    return {
        "session_id": session_id,
        "project_id": session["project_id"],
        "executed_at": time.strftime(
            "%Y-%m-%d %H:%M:%S",
            time.localtime(session["executed_at"]),
        ),
        "summary": executor.get_results_summary(),
        "html_report": executor.generate_html_report(),
        "json_report": json.loads(executor.export_results("json")),
    }
