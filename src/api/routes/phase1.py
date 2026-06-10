"""Phase 1 API routes for request building and execution."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from src.api.deps import get_current_user
from src.core.database import get_db
from src.models.models import User
from src.phase1.executor.http_executor import execute
from src.phase1.models.request import IDORequest
from src.phase1.models.workspace import ExecutionLog, SavedRequest, Workspace
from src.phase1.parsers.burp_json import parse_burp_json
from src.phase1.parsers.burp_xml import parse_burp_xml
from src.phase1.parsers.raw_http import parse_raw_http

router = APIRouter(prefix="/v1")


class Envelope(BaseModel):
    success: bool = True
    data: Any = None
    error: Optional[Any] = None


class RawParseRequest(BaseModel):
    raw_http: str


class WorkspaceCreateRequest(BaseModel):
    name: str
    target_base_url: Optional[str] = None
    description: Optional[str] = None


def _envelope(data: Any = None, error: Any = None, success: bool = True) -> Dict[str, Any]:
    return Envelope(success=success, data=data, error=error).model_dump(mode="json")


@router.post("/parse/raw")
def parse_raw(payload: RawParseRequest, current_user: User = Depends(get_current_user)):
    request = parse_raw_http(payload.raw_http, workspace_id=str(current_user.id))
    return _envelope(request)


@router.post("/parse/burp-xml")
async def parse_xml(file: UploadFile = File(...), current_user: User = Depends(get_current_user)):
    content = (await file.read()).decode("utf-8", errors="replace")
    requests = parse_burp_xml(content, workspace_id=str(current_user.id))
    return _envelope(requests)


@router.post("/parse/burp-json")
async def parse_json(file: UploadFile = File(...), current_user: User = Depends(get_current_user)):
    content = (await file.read()).decode("utf-8", errors="replace")
    requests = parse_burp_json(content, workspace_id=str(current_user.id))
    return _envelope(requests)


@router.post("/execute")
async def execute_request(payload: IDORequest, current_user: User = Depends(get_current_user)):
    result = await execute(payload)
    return _envelope(result)


@router.post("/workspaces")
def create_workspace(
    payload: WorkspaceCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    workspace = Workspace(
        name=payload.name,
        owner_user_id=str(current_user.id),
        target_base_url=payload.target_base_url,
        description=payload.description,
    )
    db.add(workspace)
    db.commit()
    db.refresh(workspace)
    return _serialize_workspace_response(workspace)


@router.get("/workspaces/{workspace_id}")
def get_workspace(
    workspace_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    workspace = _load_workspace(db, workspace_id, current_user)
    return _serialize_workspace_response(workspace)


@router.post("/workspaces/{workspace_id}/requests")
def save_request(
    workspace_id: str,
    payload: IDORequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    workspace = _load_workspace(db, workspace_id, current_user)
    saved = SavedRequest(
        workspace_id=workspace.id,
        name=payload.name,
        method=payload.method.value,
        url=payload.url,
        headers=payload.headers,
        query_params=payload.query_params,
        body=payload.body if isinstance(payload.body, str) or payload.body is None else __import__("json").dumps(payload.body),
        body_type=payload.body_type,
        cookies=payload.cookies,
        auth_detected=payload.auth.model_dump(mode="json") if payload.auth else None,
        source=payload.source,
        resource_ids=payload.resource_ids,
        request_metadata=payload.metadata,
    )
    db.add(saved)
    db.commit()
    db.refresh(saved)
    return _envelope({"id": saved.id})


def _load_workspace(db: Session, workspace_id: str, current_user: User) -> Workspace:
    workspace = (
        db.query(Workspace)
        .filter(Workspace.id == workspace_id, Workspace.owner_user_id == str(current_user.id))
        .first()
    )
    if not workspace:
        raise HTTPException(status_code=404, detail="Workspace not found")
    return workspace


def _serialize_workspace_response(workspace: Workspace) -> Dict[str, Any]:
    return _envelope(
        {
            "id": workspace.id,
            "name": workspace.name,
            "owner_user_id": workspace.owner_user_id,
            "created_at": workspace.created_at.isoformat(),
            "target_base_url": workspace.target_base_url,
            "description": workspace.description,
            "requests": [
                {
                    "id": request.id,
                    "name": request.name,
                    "method": request.method,
                    "url": request.url,
                    "source": request.source,
                }
                for request in workspace.requests
            ],
        }
    )
