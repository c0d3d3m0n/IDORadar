# Testing Guide

The project uses pytest.

## Run All Tests

```powershell
pytest
```

or:

```powershell
pytest -q
```

## Test Layout

Current test files include:

- `tests/test_api.py`
- `tests/test_auth_analyzer.py`
- `tests/test_request_engine.py`
- `tests/test_response_comparator.py`
- `tests/test_swagger_integration.py`

## Test Database

API tests override the database dependency with in-memory SQLite:

```text
sqlite://
```

The test engine uses `StaticPool` so the in-memory database can be reused across test client interactions.

## Current Test Blockers

Two common blockers were observed in the current workspace:

1. A system environment variable `DEBUG=release` causes Pydantic settings validation to fail because `debug` is a boolean.
2. The active Python environment may not have all dependencies installed, such as `jsonschema`.

Fix with:

```powershell
$env:DEBUG = "false"
pip install -r requirements.txt
pytest
```

## Useful Targeted Runs

Swagger tests:

```powershell
pytest tests/test_swagger_integration.py -v
```

API tests:

```powershell
pytest tests/test_api.py -v
```

Module tests:

```powershell
pytest tests/test_auth_analyzer.py tests/test_request_engine.py tests/test_response_comparator.py -v
```

## Notes for Future Test Work

- Add tests for migrations once migration files exist.
- Add tests for Swagger frontend/backend schema compatibility.
- Add tests for durable Swagger persistence if in-memory storage is replaced.
- Update `/` route expectations depending on whether frontend HTML or JSON status is the intended behavior.
