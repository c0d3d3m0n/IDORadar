"""API routes for traffic capture and retrieval."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from src.core.database import get_db
from src.api.deps import get_current_user
from src.models.models import CapturedRequest, Project, User
from src.api.schemas.traffic import (
    CapturedRequestCreate,
    CapturedRequestResponse,
    CapturedRequestBulk,
)
from src.modules.traffic_collector import TrafficCollector

router = APIRouter(prefix="/projects/{project_id}/traffic", tags=["Traffic"])
collector = TrafficCollector()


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


@router.post("/capture", response_model=CapturedRequestResponse, status_code=201)
def capture_request(
    project_id: int,
    payload: CapturedRequestCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    captured = collector.capture_request(
        db=db,
        project_id=project_id,
        method=payload.method.value,
        url=payload.url,
        request_headers=payload.request_headers,
        request_body=payload.request_body,
        response_status=payload.response_status,
        response_headers=payload.response_headers,
        response_body=payload.response_body,
        tags=payload.tags,
    )
    return captured


@router.post("/capture/bulk", response_model=list[CapturedRequestResponse], status_code=201)
def capture_bulk(
    project_id: int,
    payload: CapturedRequestBulk,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    results = []
    for req in payload.requests:
        captured = collector.capture_request(
            db=db,
            project_id=project_id,
            method=req.method.value,
            url=req.url,
            request_headers=req.request_headers,
            request_body=req.request_body,
            response_status=req.response_status,
            response_headers=req.response_headers,
            response_body=req.response_body,
            tags=req.tags,
        )
        results.append(captured)
    return results


@router.get("/", response_model=list[CapturedRequestResponse])
def list_traffic(
    project_id: int,
    path_filter: str = Query(None),
    method_filter: str = Query(None),
    sensitive_only: bool = Query(False),
    limit: int = Query(100, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    return collector.get_captured_requests(
        db=db,
        project_id=project_id,
        path_filter=path_filter,
        method_filter=method_filter,
        sensitive_only=sensitive_only,
        limit=limit,
        offset=offset,
    )


@router.get("/endpoints")
def list_endpoints(
    project_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    return collector.get_unique_endpoints(db, project_id)


@router.get("/{request_id}", response_model=CapturedRequestResponse)
def get_traffic_detail(
    project_id: int,
    request_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    req = (
        db.query(CapturedRequest)
        .filter(
            CapturedRequest.id == request_id,
            CapturedRequest.project_id == project_id,
        )
        .first()
    )
    if not req:
        raise HTTPException(status_code=404, detail="Request not found")
    return req


@router.delete("/{request_id}", status_code=204)
def delete_traffic(
    project_id: int,
    request_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    req = (
        db.query(CapturedRequest)
        .filter(
            CapturedRequest.id == request_id,
            CapturedRequest.project_id == project_id,
        )
        .first()
    )
    if not req:
        raise HTTPException(status_code=404, detail="Request not found")
    db.delete(req)
    db.commit()
