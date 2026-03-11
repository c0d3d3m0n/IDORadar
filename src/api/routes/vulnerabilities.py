"""API routes for vulnerabilities and reports."""

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy.orm import Session

from src.core.database import get_db
from src.api.deps import get_current_user
from src.models.models import (
    Project,
    Vulnerability,
    TestCampaign,
    User,
)
from src.api.schemas.vulnerability import (
    VulnerabilityResponse,
    VulnerabilityUpdate,
    VulnerabilitySummary,
)
from src.modules.vuln_detector import VulnerabilityDetectionEngine
from src.modules.reporter import ReportGenerator

router = APIRouter(
    prefix="/projects/{project_id}/vulnerabilities", tags=["Vulnerabilities"]
)

detection_engine = VulnerabilityDetectionEngine()
reporter = ReportGenerator()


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


@router.get("/", response_model=list[VulnerabilityResponse])
def list_vulnerabilities(
    project_id: int,
    severity: str = Query(None),
    vulnerability_type: str = Query(None),
    status: str = Query(None),
    limit: int = Query(100, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    query = (
        db.query(Vulnerability)
        .join(TestCampaign)
        .filter(TestCampaign.project_id == project_id)
    )
    if severity:
        query = query.filter(Vulnerability.severity == severity)
    if vulnerability_type:
        query = query.filter(Vulnerability.vulnerability_type == vulnerability_type)
    if status:
        query = query.filter(Vulnerability.status == status)

    return query.order_by(Vulnerability.detected_at.desc()).offset(offset).limit(limit).all()


@router.get("/summary", response_model=VulnerabilitySummary)
def vulnerability_summary(
    project_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    return detection_engine.get_project_vulnerability_summary(db, project_id)


@router.get("/{vuln_id}", response_model=VulnerabilityResponse)
def get_vulnerability(
    project_id: int,
    vuln_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    vuln = (
        db.query(Vulnerability)
        .join(TestCampaign)
        .filter(Vulnerability.id == vuln_id, TestCampaign.project_id == project_id)
        .first()
    )
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return vuln


@router.patch("/{vuln_id}", response_model=VulnerabilityResponse)
def update_vulnerability(
    project_id: int,
    vuln_id: int,
    payload: VulnerabilityUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    vuln = (
        db.query(Vulnerability)
        .join(TestCampaign)
        .filter(Vulnerability.id == vuln_id, TestCampaign.project_id == project_id)
        .first()
    )
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    update_data = payload.model_dump(exclude_unset=True)
    for key, value in update_data.items():
        setattr(vuln, key, value)
    db.commit()
    db.refresh(vuln)
    return vuln


@router.delete("/{vuln_id}", status_code=204)
def delete_vulnerability(
    project_id: int,
    vuln_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    vuln = (
        db.query(Vulnerability)
        .join(TestCampaign)
        .filter(Vulnerability.id == vuln_id, TestCampaign.project_id == project_id)
        .first()
    )
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    db.delete(vuln)
    db.commit()


# ── Report routes ──────────────────────────────────────────────────────


report_router = APIRouter(
    prefix="/projects/{project_id}/reports", tags=["Reports"]
)


@report_router.get("/campaigns/{campaign_id}/json")
def export_json_report(
    project_id: int,
    campaign_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    campaign = (
        db.query(TestCampaign)
        .filter(TestCampaign.id == campaign_id, TestCampaign.project_id == project_id)
        .first()
    )
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")

    report = reporter.generate_json_report(db, campaign_id)
    return JSONResponse(content=report)


@report_router.get("/campaigns/{campaign_id}/html", response_class=HTMLResponse)
def export_html_report(
    project_id: int,
    campaign_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    campaign = (
        db.query(TestCampaign)
        .filter(TestCampaign.id == campaign_id, TestCampaign.project_id == project_id)
        .first()
    )
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")

    html = reporter.generate_html_report(db, campaign_id)
    return HTMLResponse(content=html)
