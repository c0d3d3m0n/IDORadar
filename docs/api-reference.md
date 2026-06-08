# API Reference

All application API routes are mounted under `/api`.

Authenticated routes require:

```text
Authorization: Bearer <access_token>
```

## Health

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | Serves frontend `index.html` when present; otherwise returns JSON app status. |
| `GET` | `/health` | Returns `{"status": "ok"}`. |

## Authentication

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/api/auth/register` | Register a platform user. |
| `POST` | `/api/auth/login` | Login and receive a JWT bearer token. |

Example login response:

```json
{
  "access_token": "<jwt>",
  "token_type": "bearer"
}
```

## Projects

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/api/projects/` | Create a project. |
| `GET` | `/api/projects/` | List projects owned by the current user. |
| `GET` | `/api/projects/{project_id}` | Get one project. |
| `PATCH` | `/api/projects/{project_id}` | Update a project. |
| `DELETE` | `/api/projects/{project_id}` | Delete a project. |

## Traffic

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/api/projects/{project_id}/traffic/capture` | Capture one request/response pair. |
| `POST` | `/api/projects/{project_id}/traffic/capture/bulk` | Capture multiple request/response pairs. |
| `GET` | `/api/projects/{project_id}/traffic/` | List captured traffic. |
| `GET` | `/api/projects/{project_id}/traffic/endpoints` | List unique captured endpoints. |
| `GET` | `/api/projects/{project_id}/traffic/{request_id}` | Get one captured request. |
| `DELETE` | `/api/projects/{project_id}/traffic/{request_id}` | Delete one captured request. |

Traffic list query parameters:

- `path_filter`
- `method_filter`
- `sensitive_only`
- `limit`, maximum 500
- `offset`

## Auth Configurations

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/api/projects/{project_id}/auth-configs/` | Add a target-role auth config. |
| `GET` | `/api/projects/{project_id}/auth-configs/` | List target-role auth configs. |
| `PATCH` | `/api/projects/{project_id}/auth-configs/{config_id}` | Update a target-role auth config. |
| `DELETE` | `/api/projects/{project_id}/auth-configs/{config_id}` | Delete a target-role auth config. |

Supported auth type enum values:

- `jwt`
- `session_cookie`
- `api_key`
- `oauth`
- `basic`
- `unknown`

## Test Campaigns

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/api/projects/{project_id}/tests/` | Create a test campaign. |
| `POST` | `/api/projects/{project_id}/tests/{campaign_id}/start` | Start a campaign in the background. |
| `GET` | `/api/projects/{project_id}/tests/` | List campaigns. |
| `GET` | `/api/projects/{project_id}/tests/{campaign_id}` | Get campaign status. |
| `GET` | `/api/projects/{project_id}/tests/{campaign_id}/results` | Get campaign test results. |

Campaign result query parameters:

- `vulnerable_only`
- `limit`, maximum 500
- `offset`

## Vulnerabilities

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/projects/{project_id}/vulnerabilities/` | List vulnerabilities. |
| `GET` | `/api/projects/{project_id}/vulnerabilities/summary` | Get severity summary. |
| `GET` | `/api/projects/{project_id}/vulnerabilities/{vuln_id}` | Get one vulnerability. |
| `PATCH` | `/api/projects/{project_id}/vulnerabilities/{vuln_id}` | Update vulnerability status or metadata. |
| `DELETE` | `/api/projects/{project_id}/vulnerabilities/{vuln_id}` | Delete a vulnerability. |

Vulnerability list query parameters:

- `severity`
- `vulnerability_type`
- `status`
- `limit`, maximum 500
- `offset`

## Reports

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/projects/{project_id}/reports/campaigns/{campaign_id}/json` | Export JSON report. |
| `GET` | `/api/projects/{project_id}/reports/campaigns/{campaign_id}/html` | Export HTML report. |

## Swagger Testing

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/api/swagger/upload` | Upload an OpenAPI/Swagger spec. |
| `GET` | `/api/swagger/endpoints/{project_id}` | List extracted endpoints. |
| `POST` | `/api/swagger/env-variables` | Add environment variables for generated tests. |
| `POST` | `/api/swagger/generate-tests` | Generate test cases from the uploaded spec. |
| `POST` | `/api/swagger/execute-tests` | Execute generated tests. |
| `GET` | `/api/swagger/test-results/{session_id}` | Get session results and generated reports. |
