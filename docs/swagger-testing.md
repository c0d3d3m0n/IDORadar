# Swagger Testing Workflow

The Swagger testing feature accepts an OpenAPI/Swagger document, extracts endpoints, generates test cases, executes them, and returns result summaries.

## Core Files

- Route: `src/api/routes/swagger_test.py`
- Schemas: `src/api/schemas/swagger_test.py`
- Parser: `src/modules/swagger_parser.py`
- Environment variables: `src/modules/env_manager.py`
- Test generation: `src/modules/test_generator.py`
- Test execution: `src/modules/test_executor.py`
- UI: `frontend/swagger-tester.html`

## Workflow

### 1. Upload a Spec

```http
POST /api/swagger/upload
Authorization: Bearer <token>
Content-Type: application/json
```

```json
{
  "project_id": 1,
  "spec_name": "Example API",
  "spec_content": "{\"openapi\":\"3.0.0\",\"info\":{\"title\":\"Example\",\"version\":\"1.0.0\"},\"paths\":{}}"
}
```

The backend parses JSON first, then YAML. It requires the basic OpenAPI/Swagger structure:

- OpenAPI 3.x: `openapi`, `info`, `paths`
- Swagger 2.0: `swagger`, `info`, `paths`

### 2. Review Extracted Endpoints

```http
GET /api/swagger/endpoints/1
Authorization: Bearer <token>
```

The response includes endpoint path, method, operation ID, tags, deprecated status, and whether security is required.

### 3. Add Environment Variables

```http
POST /api/swagger/env-variables
Authorization: Bearer <token>
Content-Type: application/json
```

```json
{
  "project_id": 1,
  "variables": [
    {
      "key": "AUTH_TOKEN",
      "value": "Bearer token",
      "is_sensitive": true
    },
    {
      "key": "OTHER_USER_ID",
      "value": "42",
      "is_sensitive": false
    }
  ]
}
```

Variables can be referenced as `{{AUTH_TOKEN}}`, `{{OTHER_USER_ID}}`, and so on.

### 4. Generate Tests

```http
POST /api/swagger/generate-tests
Authorization: Bearer <token>
Content-Type: application/json
```

```json
{
  "project_id": 1,
  "include_auth_tests": true,
  "include_idor_tests": true,
  "include_parameter_tests": true
}
```

Current generated test types include:

- `standard`
- `auth`
- `parameter`
- `idor`

### 5. Execute Tests

```http
POST /api/swagger/execute-tests
Authorization: Bearer <token>
Content-Type: application/json
```

```json
{
  "project_id": 1,
  "test_types": ["auth", "idor"]
}
```

Use `test_names` to run specific test cases.

## Current Implementation Notes

The current implementation stores uploaded specs, environment managers, and test sessions in module-level dictionaries. This is convenient for early development but not durable. Data is lost when the server restarts.

Although Swagger-related SQLAlchemy models exist, the route currently does not persist uploaded specs, environment variables, or execution results to those models.

The frontend and backend currently need contract alignment. The backend expects fields such as `include_auth_tests`, while the current frontend sends fields such as `include_auth`.
