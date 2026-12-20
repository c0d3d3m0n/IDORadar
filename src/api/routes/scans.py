"""Phase 2 scan routes."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session, sessionmaker

from src.api.deps import get_current_user
from src.core.database import get_db
from src.models.models import User
from src.phase1.models.request import IDORequest, DetectedAuth, AuthType
from src.phase1.models.workspace import ExecutionLog, SavedRequest, Workspace
from src.phase2.models.scan import AuthScan, AuthScanFinding
from src.phase2.scanner.runner import run_auth_scan

router = APIRouter(prefix="/v1/scans", tags=["Auth Scans"])
logger = logging.getLogger(__name__)


class AuthScanRequest(BaseModel):
    request_id: str
    workspace_id: str


class Envelope(BaseModel):
    success: bool = True
    data: Any = None
    error: Optional[Any] = None


def _envelope(data: Any = None, error: Any = None, success: bool = True) -> Dict[str, Any]:
    return Envelope(success=success, data=data, error=error).model_dump(mode="json")


def _serialize_scan(scan: AuthScan, findings: list[AuthScanFinding]) -> Dict[str, Any]:
    return {
        "scan_id": scan.id,
        "workspace_id": scan.workspace_id,
        "request_id": scan.request_id,
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
        "findings": [
            {
                "test_id": finding.test_id,
                "test_name": finding.test_name,
                "category": finding.category,
                "sub_category": finding.sub_category,
                "severity": finding.severity,
                "status": finding.status,
                "original_request": finding.original_request,
                "modified_request": finding.modified_request,
                "original_response": finding.original_response,
                "test_response": finding.test_response,
                "evidence": finding.evidence,
                "remediation": finding.remediation,
                "cwe_id": finding.cwe_id,
                "owasp_ref": finding.owasp_ref,
            }
            for finding in findings
        ],
        "total_tests_run": scan.total_tests_run,
        "vulnerable_count": scan.vulnerable_count,
        "safe_count": scan.safe_count,
        "error_count": scan.error_count,
    }


@router.post("/auth")
async def start_auth_scan(payload: AuthScanRequest, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    workspace = _load_workspace(db, payload.workspace_id, current_user)
    saved_request = _load_saved_request(db, payload.request_id, workspace.id)
    request = _reconstruct_request(saved_request, workspace.id)
    latest_execution = (
        db.query(ExecutionLog)
        .filter(ExecutionLog.request_id == saved_request.id)
        .order_by(ExecutionLog.executed_at.desc())
        .first()
    )
    if latest_execution:
        request.metadata["baseline_response_data"] = {
            "status_code": latest_execution.status_code,
            "headers": latest_execution.response_headers or {},
        }

    scan = AuthScan(workspace_id=workspace.id, request_id=saved_request.id, status="running")
    db.add(scan)
    db.commit()
    db.refresh(scan)

    session_factory = sessionmaker(bind=db.get_bind())
    await _run_scan_task(scan.id, request, session_factory)

    db.refresh(scan)
    return _envelope({"scan_id": scan.id, "status": scan.status})


@router.get("/{scan_id}")
def get_scan(scan_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    scan = db.query(AuthScan).filter(AuthScan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    _load_workspace(db, scan.workspace_id, current_user)
    findings = db.query(AuthScanFinding).filter(AuthScanFinding.scan_id == scan.id).all()
    return _envelope(_serialize_scan(scan, findings))


@router.get("/{scan_id}/stream")
async def stream_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan = db.query(AuthScan).filter(AuthScan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    _load_workspace(db, scan.workspace_id, current_user)

    async def event_stream():
        findings = (
            db.query(AuthScanFinding)
            .filter(AuthScanFinding.scan_id == scan_id)
            .all()
        )
        for finding in findings:
            yield "data: " + json.dumps(
                {
                    "type": "finding",
                    "test_id": finding.test_id,
                    "test_name": finding.test_name,
                    "status": finding.status,
                    "severity": finding.severity,
                    "evidence": finding.evidence,
                }
            ) + "\n\n"
        yield f"data: {json.dumps({'type': 'finished', 'scan_id': scan_id})}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream")


async def _run_scan_task(scan_id: str, request: IDORequest, session_factory) -> None:
    db = None
    try:
        db = session_factory()
        scan = db.query(AuthScan).filter(AuthScan.id == scan_id).first()
        if not scan:
            return
        result = await run_auth_scan(request)
        scan.status = "completed"
        scan.finished_at = datetime.now(timezone.utc)
        scan.total_tests_run = result.total_tests_run
        scan.vulnerable_count = result.vulnerable_count
        scan.safe_count = result.safe_count
        scan.error_count = result.error_count
        db.add(scan)
        db.flush()

        for finding in result.findings:
            db.add(
                AuthScanFinding(
                    scan_id=scan.id,
                    test_id=finding.test_id,
                    test_name=finding.test_name,
                    category=finding.category,
                    sub_category=finding.sub_category,
                    severity=finding.severity.value,
                    status=finding.status.value,
                    original_request=finding.original_request,
                    modified_request=finding.modified_request,
                    original_response=finding.original_response,
                    test_response=finding.test_response,
                    evidence=finding.evidence,
                    remediation=finding.remediation,
                    cwe_id=finding.cwe_id,
                    owasp_ref=finding.owasp_ref,
                )
            )
        db.commit()
    except Exception:
        logger.exception("Passive scan failed for scan %s", scan_id)
        if db:
            db.rollback()
            scan = db.query(AuthScan).filter(AuthScan.id == scan_id).first()
            if scan:
                scan.status = "failed"
                scan.finished_at = datetime.now(timezone.utc)
                db.commit()
    finally:
        if db:
            db.close()


def _load_workspace(db: Session, workspace_id: str, current_user: User) -> Workspace:
    workspace = db.query(Workspace).filter(Workspace.id == workspace_id, Workspace.owner_user_id == str(current_user.id)).first()
    if not workspace:
        raise HTTPException(status_code=404, detail="Workspace not found")
    return workspace


def _load_saved_request(db: Session, request_id: str, workspace_id: str) -> SavedRequest:
    request = db.query(SavedRequest).filter(SavedRequest.id == request_id, SavedRequest.workspace_id == workspace_id).first()
    if not request:
        raise HTTPException(status_code=404, detail="Saved request not found")
    return request


def _reconstruct_request(saved: SavedRequest, workspace_id: str) -> IDORequest:
    body = saved.body
    try:
        if body and isinstance(body, str) and body.startswith(("{", "[")):
            import json as _json
            body = _json.loads(body)
    except Exception:
        pass
    auth = None
    if saved.auth_detected:
        try:
            auth = DetectedAuth.model_validate(saved.auth_detected)
        except Exception:
            auth = None

    if auth is None:
        from src.phase1.detectors.auth_scheme import detect_auth_scheme
        auth = detect_auth_scheme(saved.headers or {}, saved.query_params or {})

    authorization_header = (saved.headers or {}).get("Authorization") or (saved.headers or {}).get("authorization")
    if authorization_header and authorization_header.lower().startswith("bearer "):
        bearer_token = authorization_header.split(" ", 1)[1].strip()
        if not auth or auth.type != AuthType.BEARER_JWT:
            auth = DetectedAuth(
                type=AuthType.BEARER_JWT,
                token=bearer_token,
                header_name="Authorization",
                raw_value=authorization_header,
                decoded_jwt=auth.decoded_jwt if auth else None,
            )

    return IDORequest(
        id=saved.id,
        method=saved.method,
        url=saved.url,
        headers=saved.headers or {},
        query_params=saved.query_params or {},
        body=body,
        body_type=saved.body_type,
        cookies=saved.cookies or {},
        auth=auth,
        resource_ids=saved.resource_ids or [],
        source=saved.source,
        workspace_id=workspace_id,
        name=saved.name,
        metadata=saved.request_metadata or {},
    )
