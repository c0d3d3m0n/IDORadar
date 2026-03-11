"""
IDORadar — API Authorization Vulnerability Detection Platform

Main FastAPI application entry point.
"""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from src.core.config import get_settings
from src.core.database import engine, Base
from src.api.routes import auth, projects, traffic, auth_configs, testing, vulnerabilities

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
    allow_origins=["http://localhost:3000", "http://localhost:5173"],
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


@app.get("/", tags=["Health"])
def root():
    return {
        "name": settings.app_name,
        "version": settings.app_version,
        "status": "running",
    }


@app.get("/health", tags=["Health"])
def health():
    return {"status": "ok"}
