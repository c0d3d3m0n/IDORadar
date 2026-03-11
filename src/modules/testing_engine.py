"""
Authorization Testing Engine

Orchestrates the full testing workflow:
  1. Selects endpoints to test
  2. Generates manipulated requests
  3. Sends them to the target
  4. Analyzes responses
  5. Records vulnerabilities
"""

import asyncio
import logging
from datetime import datetime, timezone
from typing import Optional

import httpx
from sqlalchemy.orm import Session

from src.models.models import (
    AuthConfig,
    CapturedRequest,
    TestCampaign,
    TestResult,
    Vulnerability,
    TestStatus,
    VulnerabilityType,
    VulnerabilityStatus,
    Severity,
)
from src.modules.request_engine import RequestManipulationEngine, ManipulatedRequest
from src.modules.response_comparator import ResponseComparator

logger = logging.getLogger(__name__)


class AuthorizationTestingEngine:
    """Runs authorization tests against captured API endpoints."""

    def __init__(self):
        self.manipulation_engine = RequestManipulationEngine()
        self.comparator = ResponseComparator()

    async def run_campaign(
        self,
        db: Session,
        campaign: TestCampaign,
        auth_configs: list[AuthConfig],
        requests_to_test: list[CapturedRequest],
        timeout: float = 30.0,
        concurrency: int = 5,
    ) -> TestCampaign:
        """
        Execute a full test campaign.
        """
        campaign.status = TestStatus.RUNNING
        campaign.started_at = datetime.now(timezone.utc)
        db.commit()

        total_tests = 0
        completed_tests = 0

        try:
            # Build role mapping from auth configs
            role_map = {c.role_name: c for c in auth_configs if c.is_active}

            # Generate all manipulated requests
            all_manipulated: list[tuple[CapturedRequest, ManipulatedRequest]] = []

            for captured_req in requests_to_test:
                source_role = self._determine_source_role(
                    captured_req, auth_configs
                )

                # Token swap tests
                swapped = self.manipulation_engine.generate_token_swap_requests(
                    captured_req, auth_configs, source_role
                )
                all_manipulated.extend((captured_req, m) for m in swapped)

                # IDOR tests
                idor = self.manipulation_engine.generate_idor_requests(captured_req)
                all_manipulated.extend((captured_req, m) for m in idor)

                # Remove auth tests
                no_auth = self.manipulation_engine.generate_remove_auth_requests(
                    captured_req
                )
                all_manipulated.extend((captured_req, m) for m in no_auth)

            total_tests = len(all_manipulated)
            campaign.total_tests = total_tests
            db.commit()

            # Execute tests with controlled concurrency
            semaphore = asyncio.Semaphore(concurrency)

            async with httpx.AsyncClient(
                timeout=timeout, verify=False, follow_redirects=True
            ) as client:
                tasks = [
                    self._execute_single_test(
                        db, client, semaphore, campaign, original, manipulated
                    )
                    for original, manipulated in all_manipulated
                ]
                results = await asyncio.gather(*tasks, return_exceptions=True)

            completed_tests = sum(
                1 for r in results if not isinstance(r, Exception)
            )

            campaign.status = TestStatus.COMPLETED
            campaign.completed_tests = completed_tests

        except Exception as e:
            logger.error(f"Campaign {campaign.id} failed: {e}")
            campaign.status = TestStatus.FAILED

        campaign.finished_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(campaign)
        return campaign

    async def _execute_single_test(
        self,
        db: Session,
        client: httpx.AsyncClient,
        semaphore: asyncio.Semaphore,
        campaign: TestCampaign,
        original: CapturedRequest,
        manipulated: ManipulatedRequest,
    ) -> TestResult:
        """Execute a single manipulated request and record result."""
        async with semaphore:
            try:
                response = await client.request(
                    method=manipulated.method,
                    url=manipulated.url,
                    headers=manipulated.headers,
                    content=manipulated.body,
                )
                modified_status = response.status_code
                modified_body = response.text
                modified_headers = dict(response.headers)
            except httpx.RequestError as e:
                logger.warning(f"Request failed for {manipulated.url}: {e}")
                modified_status = None
                modified_body = str(e)
                modified_headers = None

            # Compare responses
            comparison = self.comparator.compare(
                original_status=original.response_status,
                modified_status=modified_status,
                original_body=original.response_body,
                modified_body=modified_body,
                original_headers=original.response_headers,
                modified_headers=modified_headers,
            )

            # Determine test type
            test_type = self._map_manipulation_to_test_type(
                manipulated.manipulation_type
            )

            # Record test result
            test_result = TestResult(
                campaign_id=campaign.id,
                original_request_id=manipulated.original_request_id,
                test_type=test_type,
                source_role=manipulated.source_role,
                target_role=manipulated.target_role,
                modified_url=manipulated.url,
                modified_method=manipulated.method,
                modified_headers=manipulated.headers,
                modified_body=manipulated.body,
                original_status=original.response_status,
                modified_status=modified_status,
                original_response_body=original.response_body,
                modified_response_body=modified_body,
                is_vulnerable=comparison.is_suspicious,
                confidence_score=comparison.confidence_score,
                analysis_notes="; ".join(comparison.reasons),
            )
            db.add(test_result)
            db.flush()

            # Create vulnerability record if suspicious
            if comparison.is_suspicious:
                vuln = self._create_vulnerability(
                    campaign=campaign,
                    test_result=test_result,
                    manipulated=manipulated,
                    comparison=comparison,
                )
                db.add(vuln)

            campaign.completed_tests = (campaign.completed_tests or 0) + 1
            db.commit()

            return test_result

    def _create_vulnerability(
        self,
        campaign: TestCampaign,
        test_result: TestResult,
        manipulated: ManipulatedRequest,
        comparison,
    ) -> Vulnerability:
        """Create a Vulnerability record from a suspicious test result."""
        vuln_type = self._determine_vulnerability_type(manipulated)
        severity = self._calculate_severity(comparison.confidence_score, vuln_type)

        description_parts = [
            f"Authorization bypass detected on {manipulated.method} {manipulated.url}.",
            f"Test type: {manipulated.manipulation_type}.",
            f"Source role: {manipulated.source_role}, Target role: {manipulated.target_role}.",
        ]
        description_parts.extend(comparison.reasons)

        reproduction = (
            f"1. Authenticate as role '{manipulated.target_role}'\n"
            f"2. Send {manipulated.method} request to {manipulated.url}\n"
            f"3. Include headers: Authorization token for '{manipulated.target_role}'\n"
            f"4. Observe that the server returns data/access that belongs to "
            f"'{manipulated.source_role}'"
        )

        return Vulnerability(
            campaign_id=campaign.id,
            test_result_id=test_result.id,
            vulnerability_type=vuln_type,
            severity=severity,
            status=VulnerabilityStatus.NEW,
            endpoint=manipulated.url,
            method=manipulated.method,
            parameter=", ".join(manipulated.modified_params),
            title=f"{vuln_type.value.upper()} on {manipulated.method} {manipulated.url}",
            description=" ".join(description_parts),
            reproduction_steps=reproduction,
            evidence={
                "original_status": test_result.original_status,
                "modified_status": test_result.modified_status,
                "confidence_score": comparison.confidence_score,
                "data_leaked": comparison.data_leaked,
                "body_similarity": comparison.body_similarity,
            },
        )

    # ── Helpers ────────────────────────────────────────────────────────

    @staticmethod
    def _determine_source_role(
        request: CapturedRequest, auth_configs: list[AuthConfig]
    ) -> str:
        """Try to match the request's auth token to a known role."""
        if not request.request_headers:
            return "unknown"

        auth_header = ""
        for k, v in request.request_headers.items():
            if k.lower() == "authorization":
                auth_header = v
                break

        if not auth_header:
            return "unknown"

        # Extract token value
        token = auth_header
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()

        for config in auth_configs:
            if config.token_value == token:
                return config.role_name

        return "unknown"

    @staticmethod
    def _map_manipulation_to_test_type(manipulation_type: str) -> str:
        mapping = {
            "token_swap": "privilege_escalation",
            "id_replace": "idor",
            "combined": "combined_idor_escalation",
            "remove_auth": "missing_access_control",
        }
        return mapping.get(manipulation_type, manipulation_type)

    @staticmethod
    def _determine_vulnerability_type(
        manipulated: ManipulatedRequest,
    ) -> VulnerabilityType:
        if manipulated.manipulation_type == "id_replace":
            return VulnerabilityType.IDOR
        elif manipulated.manipulation_type == "token_swap":
            if manipulated.source_role in ("admin", "superadmin", "manager"):
                return VulnerabilityType.VERTICAL_PRIVILEGE_ESCALATION
            return VulnerabilityType.HORIZONTAL_PRIVILEGE_ESCALATION
        elif manipulated.manipulation_type == "remove_auth":
            return VulnerabilityType.MISSING_ACCESS_CONTROL
        elif manipulated.manipulation_type == "combined":
            return VulnerabilityType.IDOR
        return VulnerabilityType.IMPROPER_OBJECT_AUTHORIZATION

    @staticmethod
    def _calculate_severity(
        confidence: int, vuln_type: VulnerabilityType
    ) -> Severity:
        """Calculate severity based on confidence and vulnerability type."""
        type_weight = {
            VulnerabilityType.IDOR: 1.2,
            VulnerabilityType.VERTICAL_PRIVILEGE_ESCALATION: 1.5,
            VulnerabilityType.HORIZONTAL_PRIVILEGE_ESCALATION: 1.3,
            VulnerabilityType.MISSING_ACCESS_CONTROL: 1.4,
            VulnerabilityType.IMPROPER_OBJECT_AUTHORIZATION: 1.1,
        }
        weighted = confidence * type_weight.get(vuln_type, 1.0)

        if weighted >= 90:
            return Severity.CRITICAL
        elif weighted >= 70:
            return Severity.HIGH
        elif weighted >= 50:
            return Severity.MEDIUM
        elif weighted >= 30:
            return Severity.LOW
        return Severity.INFO
