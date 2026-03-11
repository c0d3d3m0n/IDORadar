"""API routes for test campaigns and vulnerability scanning."""

import asyncio
from fastapi import APIRouter, Depends, HTTPException, Query, BackgroundTasks
from sqlalchemy.orm import Session

from src.core.database import get_db
from src.api.deps import get_current_user
from src.models.models import (
    Project,
    TestCampaign,
    TestResult,
    User,
    TestStatus,
)
from src.api.schemas.testing import (
    TestCampaignCreate,
    TestCampaignResponse,
    TestResultResponse,
)
from src.modules.vuln_detector import VulnerabilityDetectionEngine

router = APIRouter(
    prefix="/projects/{project_id}/tests", tags=["Testing"]
)

detection_engine = VulnerabilityDetectionEngine()


def _get_project_or_404(
    project_id: int, db: Session, current_user: User
) -> Project:
    project = (
        db.query(Project)
        .filter(Project.id == project_id, Project.owner_id == current_user.id)
        .first()
    )
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    return project


def _run_scan_in_background(
    db_url: str,
    project_id: int,
    campaign_name: str,
    description: str | None,
    sensitive_only: bool,
):
    """Run the scan in a background thread with its own DB session."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    engine = create_engine(db_url, pool_pre_ping=True)
    SessionFactory = sessionmaker(bind=engine)
    db = SessionFactory()
    try:
        asyncio.run(
            detection_engine.run_full_scan(
                db=db,
                project_id=project_id,
                campaign_name=campaign_name,
                description=description,
                sensitive_only=sensitive_only,
            )
        )
    finally:
        db.close()


@router.post("/", response_model=TestCampaignResponse, status_code=201)
def create_campaign(
    project_id: int,
    payload: TestCampaignCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    campaign = TestCampaign(
        project_id=project_id,
        name=payload.name,
        description=payload.description,
    )
    db.add(campaign)
    db.commit()
    db.refresh(campaign)
    return campaign


@router.post("/{campaign_id}/start", response_model=TestCampaignResponse)
def start_campaign(
    project_id: int,
    campaign_id: int,
    sensitive_only: bool = Query(True),
    background_tasks: BackgroundTasks = BackgroundTasks(),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    campaign = (
        db.query(TestCampaign)
        .filter(
            TestCampaign.id == campaign_id,
            TestCampaign.project_id == project_id,
        )
        .first()
    )
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")

    if campaign.status in (TestStatus.RUNNING, TestStatus.COMPLETED):
        raise HTTPException(
            status_code=400,
            detail=f"Campaign is already {campaign.status.value}",
        )

    from src.core.config import get_settings

    settings = get_settings()

    background_tasks.add_task(
        _run_scan_in_background,
        db_url=settings.database_url,
        project_id=project_id,
        campaign_name=campaign.name,
        description=campaign.description,
        sensitive_only=sensitive_only,
    )

    campaign.status = TestStatus.RUNNING
    db.commit()
    db.refresh(campaign)
    return campaign


@router.get("/", response_model=list[TestCampaignResponse])
def list_campaigns(
    project_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    return (
        db.query(TestCampaign)
        .filter(TestCampaign.project_id == project_id)
        .order_by(TestCampaign.created_at.desc())
        .all()
    )


@router.get("/{campaign_id}", response_model=TestCampaignResponse)
def get_campaign(
    project_id: int,
    campaign_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    campaign = (
        db.query(TestCampaign)
        .filter(
            TestCampaign.id == campaign_id,
            TestCampaign.project_id == project_id,
        )
        .first()
    )
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
    return campaign


@router.get("/{campaign_id}/results", response_model=list[TestResultResponse])
def get_campaign_results(
    project_id: int,
    campaign_id: int,
    vulnerable_only: bool = Query(False),
    limit: int = Query(100, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    query = db.query(TestResult).filter(TestResult.campaign_id == campaign_id)
    if vulnerable_only:
        query = query.filter(TestResult.is_vulnerable.is_(True))
    return query.offset(offset).limit(limit).all()
