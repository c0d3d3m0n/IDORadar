"""API routes for auth configuration (target app role tokens)."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from src.core.database import get_db
from src.api.deps import get_current_user
from src.models.models import AuthConfig, Project, User
from src.api.schemas.auth_config import (
    AuthConfigCreate,
    AuthConfigUpdate,
    AuthConfigResponse,
)

router = APIRouter(
    prefix="/projects/{project_id}/auth-configs", tags=["Auth Configuration"]
)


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


@router.post("/", response_model=AuthConfigResponse, status_code=201)
def create_auth_config(
    project_id: int,
    payload: AuthConfigCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    config = AuthConfig(
        project_id=project_id,
        role_name=payload.role_name,
        auth_type=payload.auth_type,
        token_value=payload.token_value,
        headers=payload.headers,
    )
    db.add(config)
    db.commit()
    db.refresh(config)
    return config


@router.get("/", response_model=list[AuthConfigResponse])
def list_auth_configs(
    project_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    return (
        db.query(AuthConfig)
        .filter(AuthConfig.project_id == project_id)
        .all()
    )


@router.patch("/{config_id}", response_model=AuthConfigResponse)
def update_auth_config(
    project_id: int,
    config_id: int,
    payload: AuthConfigUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    config = (
        db.query(AuthConfig)
        .filter(AuthConfig.id == config_id, AuthConfig.project_id == project_id)
        .first()
    )
    if not config:
        raise HTTPException(status_code=404, detail="Auth config not found")

    update_data = payload.model_dump(exclude_unset=True)
    for key, value in update_data.items():
        setattr(config, key, value)

    db.commit()
    db.refresh(config)
    return config


@router.delete("/{config_id}", status_code=204)
def delete_auth_config(
    project_id: int,
    config_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _get_project_or_404(project_id, db, current_user)
    config = (
        db.query(AuthConfig)
        .filter(AuthConfig.id == config_id, AuthConfig.project_id == project_id)
        .first()
    )
    if not config:
        raise HTTPException(status_code=404, detail="Auth config not found")

    db.delete(config)
    db.commit()
