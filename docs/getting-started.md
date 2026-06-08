# Getting Started

## Prerequisites

- Python 3.11 or newer.
- PostgreSQL 14 or newer.
- Docker and Docker Compose, if using containers.

The Dockerfile currently uses Python 3.12 slim.

## Local Setup

Create and activate a virtual environment:

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
pip install -r requirements.txt
```

Create an environment file:

```powershell
Copy-Item .env.example .env
```

Update `.env` with your database connection and secret key.

Start the application:

```powershell
uvicorn src.api.main:app --reload
```

The application serves:

- API: `http://localhost:8000`
- Interactive API docs: `http://localhost:8000/docs`
- Health check: `http://localhost:8000/health`
- Static frontend: `http://localhost:8000/`

## Docker Setup

Start PostgreSQL and the API:

```powershell
docker compose up --build
```

The API container uses the database service URL:

```text
postgresql://idoradar:idoradar_secret@db:5432/idoradar
```

## First Workflow

1. Register a user with `POST /api/auth/register`.
2. Login with `POST /api/auth/login`.
3. Use the returned bearer token in the `Authorization` header.
4. Create a project with `POST /api/projects/`.
5. Add auth configs for target application roles.
6. Capture traffic or upload a Swagger/OpenAPI spec.
7. Generate and run tests.
8. Review vulnerabilities and reports.

## Common Local Issue

If the machine environment has `DEBUG=release`, Pydantic will fail because `Settings.debug` is a boolean. Use `DEBUG=true` or `DEBUG=false`.
