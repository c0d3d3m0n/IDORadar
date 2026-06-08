# Current Status and Known Issues

This document reflects the current project state observed from the repository.

## Summary

The project has a clear architecture and many implemented modules, but it should be treated as an active prototype until the issues below are addressed.

## Confirmed Status

- FastAPI backend exists and registers all main routers.
- Static frontend files exist.
- SQLAlchemy models cover the core domain.
- Tests exist for API routes and core modules.
- Swagger/OpenAPI testing files exist.
- Docker and Docker Compose files exist.
- Alembic scaffolding exists.

## Known Issues

### Test Collection Can Fail Because of `DEBUG`

If the machine environment contains:

```text
DEBUG=release
```

Pydantic settings fail because `debug` expects a boolean. Use:

```powershell
$env:DEBUG = "false"
```

or remove the incompatible environment variable.

### Dependencies May Not Be Installed Locally

`jsonschema` is required by `src/modules/swagger_parser.py`. If the active Python environment has not installed `requirements.txt`, tests importing the app will fail.

### Missing Alembic Revisions

`migrations/versions/` currently has no migration files. `alembic upgrade head` will not create the schema until revisions are generated.

### Swagger Execution Precondition Bug

`src/api/routes/swagger_test.py` contains an invalid check before executing generated tests:

```python
if payload.project_id not in swagger_specs.get(payload.project_id, {}).get("generator"):
```

This should be replaced with a direct check for the `"generator"` key or a falsey generator value.

### Swagger State Is In Memory

Swagger specs, environment managers, and test sessions are stored in module-level dictionaries. They are lost on restart and are not safe for multiple workers.

### Swagger Models Are Not Fully Used

Models for `swagger_projects`, `environment_variables`, and `swagger_test_executions` exist, but the current Swagger route stores most state in memory instead of the database.

### Frontend and Backend Contract Mismatch

`frontend/swagger-tester.html` currently sends some field names that do not match `src/api/schemas/swagger_test.py`.

Examples:

- Frontend sends `include_auth`; backend expects `include_auth_tests`.
- Frontend sends `include_idor`; backend expects `include_idor_tests`.
- Frontend sends `include_params`; backend expects `include_parameter_tests`.

The frontend also reads result fields such as `data.total`, `result.status_code`, and `result.message`, while the backend returns `total_tests`, `response_status`, and `error_message`.

### Root Route Test Mismatch

`src/api/main.py` serves `frontend/index.html` from `/` when the frontend directory exists. Some tests expect JSON status from `/`. The intended behavior should be chosen and tests updated accordingly.

### Encoding Artifacts

Several files show mojibake artifacts such as `â€”` and `âœ…`. These should be normalized to UTF-8 or replaced with ASCII punctuation.

## Recommended Next Work

1. Fix local configuration and install dependencies.
2. Fix the Swagger execution precondition bug.
3. Align frontend Swagger requests and response rendering with backend schemas.
4. Generate initial Alembic migrations.
5. Replace in-memory Swagger state with database persistence.
6. Decide whether `/` should return frontend HTML or JSON status.
7. Normalize encoding artifacts.
8. Re-run the full pytest suite.
