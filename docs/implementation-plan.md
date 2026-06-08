# IDORadar Implementation Plan

This plan converts the original product vision into a roadmap that matches the current repository state. The project already has a FastAPI backend, SQLAlchemy models, Swagger/OpenAPI testing modules, and integration coverage. The remaining work is about hardening the existing flow, removing prototype shortcuts, and expanding coverage.

## Current State

- FastAPI app wiring is in place in `src/api/main.py`.
- Core Swagger/OpenAPI testing pieces exist in `src/modules/swagger_parser.py`, `src/modules/test_generator.py`, `src/modules/test_executor.py`, and `src/api/routes/swagger_test.py`.
- Persistence models already exist for Swagger projects, environment variables, and executions in `src/models/models.py`.
- Status and known issues are already documented in `docs/status-and-known-issues.md`.

## Goal

Turn the current prototype into a stable, persistent, and testable API authorization scanning platform with Swagger testing as the most mature workflow.

## Phase 1: Stabilize the Swagger Workflow

Focus:
- Fix the Swagger execution precondition bug documented in `docs/status-and-known-issues.md`.
- Align request and response field names between `frontend/swagger-tester.html` and `src/api/schemas/swagger_test.py`.
- Make `src/api/routes/swagger_test.py` use a single, predictable flow for upload, generate, execute, and results.

Deliverables:
- Swagger tests can be uploaded, generated, executed, and retrieved without relying on ad hoc in-memory behavior.
- Frontend and backend agree on payload and result shapes.

## Phase 2: Replace In-Memory Swagger State

Focus:
- Persist Swagger specs in `swagger_projects`.
- Persist environment variables in `environment_variables`.
- Persist execution summaries and reports in `swagger_test_executions`.
- Remove or reduce module-level dictionaries in `src/api/routes/swagger_test.py`.

Deliverables:
- Swagger state survives process restarts.
- Multiple workers can access the same stored project data.
- Report generation reads from the database instead of transient memory.

## Phase 3: Expand Parsing Coverage

Focus:
- Add or harden import paths for Burp XML, Burp JSON, raw HTTP text, and Postman collections.
- Keep `SwaggerParser` responsible for OpenAPI/Swagger only.
- Normalize all inputs into one request representation for testing.

Deliverables:
- A single internal request model can represent traffic from all supported sources.
- New parsers can be added without changing the downstream test engine.

## Phase 4: Improve Test Intelligence

Focus:
- Strengthen IDOR target detection beyond simple `{id}` replacement.
- Improve `ResponseComparator` heuristics for cross-user comparison and leakage detection.
- Expand test generation rules for auth bypass, privilege escalation, and parameter abuse.

Deliverables:
- Test generation is based on endpoint semantics, not only path patterns.
- Suspicious responses are scored with more reliable evidence.

## Phase 5: Reporting and UX

Focus:
- Generate stable HTML and JSON reports from persisted execution records.
- Keep the Swagger tester dashboard in sync with the API contract.
- Add clear failure states and progress feedback in the UI.

Deliverables:
- Reports can be re-opened after the original run.
- The UI reflects real execution state instead of inferred client state.

## Phase 6: Validation and Hardening

Focus:
- Add regression tests for the Swagger route flow and the response comparator.
- Add integration coverage for upload, generate, execute, and result retrieval.
- Verify database migrations and app startup behavior in a clean environment.

Deliverables:
- The full test suite passes in a fresh environment.
- Known issues are either resolved or explicitly documented.

## Recommended Execution Order

1. Fix the Swagger route bug and contract mismatches.
2. Move Swagger state into the database models already present in the repo.
3. Tighten parser and comparator behavior.
4. Expand import formats and coverage.
5. Finish report persistence and UI alignment.
6. Run and stabilize the integration test suite.

## Primary Files

- `src/api/main.py`
- `src/api/routes/swagger_test.py`
- `src/api/schemas/swagger_test.py`
- `src/modules/swagger_parser.py`
- `src/modules/test_generator.py`
- `src/modules/test_executor.py`
- `src/modules/response_comparator.py`
- `src/models/models.py`
- `docs/status-and-known-issues.md`
- `frontend/swagger-tester.html`
