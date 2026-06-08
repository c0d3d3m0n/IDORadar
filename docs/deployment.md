# Deployment Guide

## Docker Compose

The included `docker-compose.yml` starts:

- PostgreSQL 16 Alpine
- The FastAPI API service

Run:

```powershell
docker compose up --build
```

The API is exposed on:

```text
http://localhost:8000
```

## Dockerfile

The Dockerfile:

- Uses `python:3.12-slim`
- Installs `libpq-dev` and `gcc`
- Installs Python dependencies from `requirements.txt`
- Copies the app into `/app`
- Starts Uvicorn on port 8000

## Production Checklist

Before production deployment:

- Set a strong `SECRET_KEY`.
- Restrict CORS origins in `src/api/main.py`.
- Use Alembic migrations instead of startup `create_all`.
- Remove or disable reload mode.
- Use a managed PostgreSQL instance or durable PostgreSQL volume.
- Add TLS at a reverse proxy or platform load balancer.
- Ensure logs do not expose target API secrets, bearer tokens, or captured sensitive responses.
- Replace in-memory Swagger testing state with persistent storage or a shared cache.
- Review static frontend authentication behavior.

## Suggested Production Command

For a simple container deployment:

```bash
uvicorn src.api.main:app --host 0.0.0.0 --port 8000
```

For multi-worker deployments, ensure all runtime state is stored in the database or shared infrastructure. The current Swagger testing route keeps important state in memory, so multiple workers can behave inconsistently.
