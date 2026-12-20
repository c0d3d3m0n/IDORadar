"""Administrative endpoints for passive scan definition management."""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends

from src.api.deps import get_current_user
from src.models.models import User
from src.phase2.scanner.registry import get_registry, reload_registry

router = APIRouter(prefix="/v1/admin", tags=["Admin"])


@router.post("/registry/reload")
def reload_passive_registry(
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    """Reload passive definitions from the bundled YAML directory."""
    definitions = reload_registry()
    return {
        "success": True,
        "data": {"loaded": len(definitions)},
        "error": None,
    }


@router.get("/registry")
def list_passive_registry(
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    definitions = get_registry()
    return {
        "success": True,
        "data": [
            definition.model_dump(mode="json") for definition in definitions
        ],
        "error": None,
    }
