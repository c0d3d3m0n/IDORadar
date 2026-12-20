"""
IDORadar — API Authorization Vulnerability Detection Platform

Main FastAPI application entry point.
"""

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from src.core.config import get_settings
from src.core.database import engine, Base
from src.api.routes import (
    admin,
    auth,
    projects,
    traffic,
    auth_configs,
    testing,
    vulnerabilities,
    swagger_test,
    phase1,
    scans,
)
from src.phase2.scanner.registry import load_test_registry

FRONTEND_DIR = Path(__file__).resolve().parent.parent.parent / "frontend"

settings = get_settings()

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Create database tables on startup (dev convenience)."""
    logger.info("Creating database tables …")
    Base.metadata.create_all(bind=engine)
    loaded_definitions = load_test_registry()
    logger.info("Loaded %s passive test definitions.", len(loaded_definitions))
    logger.info("IDORadar started.")
    yield
    logger.info("IDORadar shutting down.")


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "API Authorization Vulnerability Detection Platform for identifying "
        "Broken Access Control in Web Applications."
    ),
    lifespan=lifespan,
)

# ── CORS ───────────────────────────────────────────────────────────────

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Routers ────────────────────────────────────────────────────────────

app.include_router(auth.router, prefix="/api")
app.include_router(projects.router, prefix="/api")
app.include_router(traffic.router, prefix="/api")
app.include_router(auth_configs.router, prefix="/api")
app.include_router(testing.router, prefix="/api")
app.include_router(vulnerabilities.router, prefix="/api")
app.include_router(vulnerabilities.report_router, prefix="/api")
app.include_router(swagger_test.router, prefix="/api")
app.include_router(phase1.router, prefix="/api")
app.include_router(scans.router, prefix="/api")
app.include_router(admin.router, prefix="/api")

# ── Static files & landing page ────────────────────────────────────

if FRONTEND_DIR.is_dir():
    app.mount(
        "/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static"
    )


@app.get("/", tags=["Health"])
def root(request: Request):
    accept_header = request.headers.get("accept", "")
    if FRONTEND_DIR.is_dir() and "text/html" in accept_header:
        return FileResponse(str(FRONTEND_DIR / "index.html"))
    return {
        "name": settings.app_name,
        "version": settings.app_version,
        "status": "running",
    }


@app.get("/health", tags=["Health"])
def health():
    return {"status": "ok"}
