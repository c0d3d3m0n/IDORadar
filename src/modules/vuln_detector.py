"""
Vulnerability Detection Engine

High-level orchestrator that ties together the testing pipeline.
Provides a simple interface for running full vulnerability scans.
"""

import logging
from typing import Optional
from collections import Counter

from sqlalchemy.orm import Session

from src.models.models import (
    AuthConfig,
    CapturedRequest,
    Project,
    TestCampaign,
    TestStatus,
    Vulnerability,
    VulnerabilityStatus,
    Severity,
)
from src.modules.testing_engine import AuthorizationTestingEngine

logger = logging.getLogger(__name__)


class VulnerabilityDetectionEngine:
    """Top-level engine for running vulnerability detection scans."""

    def __init__(self):
        self.testing_engine = AuthorizationTestingEngine()

    async def run_full_scan(
        self,
        db: Session,
        project_id: int,
        campaign_name: str,
        description: Optional[str] = None,
        sensitive_only: bool = True,
        concurrency: int = 5,
        timeout: float = 30.0,
    ) -> TestCampaign:
        """
        Run a complete vulnerability scan for a project.

        1. Loads auth configs for the project
        2. Selects endpoints to test
        3. Creates a test campaign
        4. Runs all authorization tests
        5. Returns the completed campaign with results
        """
        # Load project auth configurations
        auth_configs = (
            db.query(AuthConfig)
            .filter(AuthConfig.project_id == project_id, AuthConfig.is_active.is_(True))
            .all()
        )

        if not auth_configs:
            logger.warning(f"No auth configs found for project {project_id}")
            campaign = TestCampaign(
                project_id=project_id,
                name=campaign_name,
                description="No auth configs available – scan skipped.",
                status=TestStatus.FAILED,
            )
            db.add(campaign)
            db.commit()
            db.refresh(campaign)
            return campaign

        # Select requests to test
        query = db.query(CapturedRequest).filter(
            CapturedRequest.project_id == project_id
        )
        if sensitive_only:
            query = query.filter(CapturedRequest.is_sensitive.is_(True))

        requests_to_test = query.all()

        if not requests_to_test:
            logger.warning(f"No captured requests to test for project {project_id}")
            campaign = TestCampaign(
                project_id=project_id,
                name=campaign_name,
                description="No captured requests available – scan skipped.",
                status=TestStatus.FAILED,
            )
            db.add(campaign)
            db.commit()
            db.refresh(campaign)
            return campaign

        # Create campaign
        campaign = TestCampaign(
            project_id=project_id,
            name=campaign_name,
            description=description or f"Full scan of {len(requests_to_test)} endpoints",
        )
        db.add(campaign)
        db.commit()
        db.refresh(campaign)

        # Run the test campaign
        campaign = await self.testing_engine.run_campaign(
            db=db,
            campaign=campaign,
            auth_configs=auth_configs,
            requests_to_test=requests_to_test,
            timeout=timeout,
            concurrency=concurrency,
        )

        return campaign

    def get_vulnerability_summary(
        self, db: Session, campaign_id: int
    ) -> dict:
        """Get a summary of vulnerabilities for a campaign."""
        vulns = (
            db.query(Vulnerability)
            .filter(Vulnerability.campaign_id == campaign_id)
            .all()
        )

        severity_counts = Counter(v.severity for v in vulns)
        type_counts = Counter(v.vulnerability_type for v in vulns)
        status_counts = Counter(v.status for v in vulns)

        return {
            "total": len(vulns),
            "critical": severity_counts.get(Severity.CRITICAL, 0),
            "high": severity_counts.get(Severity.HIGH, 0),
            "medium": severity_counts.get(Severity.MEDIUM, 0),
            "low": severity_counts.get(Severity.LOW, 0),
            "info": severity_counts.get(Severity.INFO, 0),
            "by_type": {k.value: v for k, v in type_counts.items()},
            "by_status": {k.value: v for k, v in status_counts.items()},
        }

    def get_project_vulnerability_summary(
        self, db: Session, project_id: int
    ) -> dict:
        """Get a summary across all campaigns for a project."""
        vulns = (
            db.query(Vulnerability)
            .join(TestCampaign)
            .filter(TestCampaign.project_id == project_id)
            .all()
        )

        severity_counts = Counter(v.severity for v in vulns)
        type_counts = Counter(v.vulnerability_type for v in vulns)
        status_counts = Counter(v.status for v in vulns)

        return {
            "total": len(vulns),
            "critical": severity_counts.get(Severity.CRITICAL, 0),
            "high": severity_counts.get(Severity.HIGH, 0),
            "medium": severity_counts.get(Severity.MEDIUM, 0),
            "low": severity_counts.get(Severity.LOW, 0),
            "info": severity_counts.get(Severity.INFO, 0),
            "by_type": {k.value: v for k, v in type_counts.items()},
            "by_status": {k.value: v for k, v in status_counts.items()},
        }
