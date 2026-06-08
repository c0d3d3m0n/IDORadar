# Architecture

IDORadar is organized into API routes, Pydantic schemas, SQLAlchemy models, reusable modules, and static frontend pages.

## Request Flow

```text
Client or frontend
  -> FastAPI route in src/api/routes/
  -> Pydantic schema validation in src/api/schemas/
  -> Auth dependency in src/api/deps.py where required
  -> SQLAlchemy session from src/core/database.py
  -> Domain module in src/modules/
  -> Database models in src/models/models.py
```

## Backend Layers

### API Layer

`src/api/main.py` creates the FastAPI app, configures CORS, registers routers, mounts frontend static files, and exposes health endpoints.

Routes live in `src/api/routes/`:

- `auth.py`: registration and login.
- `projects.py`: project CRUD.
- `traffic.py`: traffic capture and retrieval.
- `auth_configs.py`: target role auth tokens/configuration.
- `testing.py`: scan campaigns and results.
- `vulnerabilities.py`: vulnerability listing, status updates, and report exports.
- `swagger_test.py`: Swagger/OpenAPI upload, test generation, and test execution.

### Schema Layer

`src/api/schemas/` contains Pydantic models for request and response validation.

### Core Layer

- `config.py`: environment-backed settings.
- `database.py`: SQLAlchemy engine, session factory, and declarative base.
- `security.py`: password hashing and JWT helpers.

### Model Layer

`src/models/models.py` defines users, projects, auth configs, captured requests, campaigns, results, vulnerabilities, and Swagger-related records.

### Module Layer

`src/modules/` contains the core analysis and execution logic:

- `auth_analyzer.py`: detects authentication mechanisms.
- `traffic_collector.py`: stores and queries captured request/response pairs.
- `request_engine.py`: manipulates requests for IDOR and auth tests.
- `response_comparator.py`: compares original and modified responses.
- `testing_engine.py`: orchestrates authorization testing.
- `vuln_detector.py`: detects and records vulnerabilities.
- `reporter.py`: generates JSON and HTML reports.
- `swagger_parser.py`: parses OpenAPI/Swagger specs.
- `env_manager.py`: manages variable substitution and sensitive values.
- `test_generator.py`: generates Swagger-based tests.
- `test_executor.py`: executes generated tests with `httpx`.

## Frontend

The frontend is static HTML, CSS, and JavaScript under `frontend/`. It is mounted by FastAPI at `/static`, while `/` serves `frontend/index.html` when the directory exists.

## Runtime State

Most primary project data is modeled in the database. The current Swagger testing route also keeps some state in module-level dictionaries, which means Swagger specs, environment managers, and active test sessions are lost on restart.
