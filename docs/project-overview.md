# Project Overview

IDORadar is a FastAPI-based platform for finding API authorization weaknesses. It helps capture API traffic, model target application roles, generate authorization tests, execute those tests, compare responses, and report suspected vulnerabilities.

## Main Capabilities

- User registration and JWT login.
- Project management for target applications.
- API traffic capture and storage.
- Target-role authentication configuration.
- Authorization test campaigns.
- Vulnerability detection and reporting.
- Swagger/OpenAPI upload, endpoint extraction, test generation, and execution.
- Static frontend pages for login, registration, dashboard, and Swagger testing.

## Vulnerability Classes

IDORadar is designed around these findings:

- IDOR: changing object identifiers to access another user's resource.
- Horizontal privilege escalation: same-level users accessing each other's resources.
- Vertical privilege escalation: lower-privileged users accessing higher-privileged routes.
- Missing access control: endpoints available without authentication.
- Improper object authorization: object-level permission failures.

## Technology Stack

- Backend: FastAPI
- Database: PostgreSQL with SQLAlchemy ORM
- Migrations: Alembic
- Authentication: JWT with `python-jose`
- HTTP testing: `httpx`
- OpenAPI parsing: local parser plus JSON/YAML support
- Frontend: static HTML, CSS, JavaScript, Tailwind CDN in some pages
- Tests: pytest and FastAPI TestClient

## Repository Layout

```text
IDORadar/
  src/
    api/
      main.py
      deps.py
      routes/
      schemas/
    core/
      config.py
      database.py
      security.py
    models/
      models.py
    modules/
      auth_analyzer.py
      env_manager.py
      reporter.py
      request_engine.py
      response_comparator.py
      swagger_parser.py
      test_executor.py
      test_generator.py
      testing_engine.py
      traffic_collector.py
      vuln_detector.py
  frontend/
  migrations/
  tests/
  docs/
```
