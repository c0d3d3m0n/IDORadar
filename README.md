# IDORadar

**API Authorization Vulnerability Detection Platform** for identifying Broken Access Control in Web Applications.

IDORadar automatically analyzes API requests and responses to detect authorization flaws including IDOR, horizontal/vertical privilege escalation, and missing access control checks.

---

## Features

- **API Traffic Capture** — Collect API requests/responses via REST endpoints or proxy integration
- **Authentication Analysis** — Auto-detect JWT, session cookies, API keys, OAuth tokens
- **Request Manipulation** — Automatic ID enumeration, token swapping, auth removal
- **Authorization Testing** — Multi-role simulation with concurrent test execution
- **Response Comparison** — Intelligent body similarity analysis and data leak detection
- **Vulnerability Detection** — IDOR, horizontal/vertical privilege escalation, missing access control
- **Reporting** — JSON and HTML vulnerability reports with severity ratings

## Detected Vulnerability Types

| Type | Description |
|------|-------------|
| IDOR | Insecure Direct Object Reference — accessing other users' resources by changing IDs |
| Horizontal Privilege Escalation | User A accessing User B's data (same role level) |
| Vertical Privilege Escalation | Regular user accessing admin-only endpoints |
| Missing Access Control | Endpoints accessible without any authentication |
| Improper Object Authorization | Incorrect object-level permission checks |

---

## Quick Start

### Prerequisites

- Python 3.11+
- PostgreSQL 14+ (or use Docker)
- Docker & Docker Compose (optional)

### Option 1: Docker (Recommended)

```bash
# Clone and enter project
cd IDORadar

# Copy environment file
cp .env.example .env

# Start everything
docker-compose up --build
```

The API will be available at `http://localhost:8000`.  
Swagger docs at `http://localhost:8000/docs`.

### Option 2: Local Development

```bash
# Create virtual environment
python -m venv venv
venv\Scripts\activate    # Windows
# source venv/bin/activate  # Linux/Mac

# Install dependencies
pip install -r requirements.txt

# Copy and configure environment
cp .env.example .env
# Edit .env with your PostgreSQL credentials

# Run the server
uvicorn src.api.main:app --reload
```

---

## Project Structure

```
IDORadar/
├── src/
│   ├── api/
│   │   ├── main.py                # FastAPI application entry point
│   │   ├── deps.py                # Shared dependencies (auth)
│   │   ├── routes/
│   │   │   ├── auth.py            # Register / Login
│   │   │   ├── projects.py        # Project CRUD
│   │   │   ├── traffic.py         # Traffic capture & retrieval
│   │   │   ├── auth_configs.py    # Target app role tokens
│   │   │   ├── testing.py         # Test campaigns
│   │   │   └── vulnerabilities.py # Vulnerability management & reports
│   │   └── schemas/               # Pydantic request/response models
│   ├── core/
│   │   ├── config.py              # App configuration
│   │   ├── database.py            # SQLAlchemy engine & session
│   │   └── security.py            # Password hashing & JWT
│   ├── models/
│   │   └── models.py              # SQLAlchemy ORM models
│   └── modules/
│       ├── auth_analyzer.py       # Authentication mechanism detection
│       ├── traffic_collector.py   # API traffic capture service
│       ├── request_engine.py      # Request manipulation engine
│       ├── response_comparator.py # Response comparison & analysis
│       ├── testing_engine.py      # Authorization testing orchestrator
│       ├── vuln_detector.py       # High-level vulnerability detection
│       └── reporter.py            # Report generation (JSON/HTML)
├── tests/
│   ├── test_auth_analyzer.py
│   ├── test_request_engine.py
│   ├── test_response_comparator.py
│   └── test_api.py
├── migrations/                    # Alembic database migrations
├── docker-compose.yml
├── Dockerfile
├── requirements.txt
└── README.md
```

---

## API Endpoints

### Authentication
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/auth/register` | Register new user |
| POST | `/api/auth/login` | Login and get JWT token |

### Projects
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/projects/` | Create project |
| GET | `/api/projects/` | List projects |
| GET | `/api/projects/{id}` | Get project |
| PATCH | `/api/projects/{id}` | Update project |
| DELETE | `/api/projects/{id}` | Delete project |

### Traffic Capture
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/projects/{id}/traffic/capture` | Capture single request |
| POST | `/api/projects/{id}/traffic/capture/bulk` | Capture multiple requests |
| GET | `/api/projects/{id}/traffic/` | List captured traffic |
| GET | `/api/projects/{id}/traffic/endpoints` | List unique endpoints |
| GET | `/api/projects/{id}/traffic/{req_id}` | Get request detail |
| DELETE | `/api/projects/{id}/traffic/{req_id}` | Delete request |

### Auth Configuration
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/projects/{id}/auth-configs/` | Add role token |
| GET | `/api/projects/{id}/auth-configs/` | List role tokens |
| PATCH | `/api/projects/{id}/auth-configs/{cfg_id}` | Update role token |
| DELETE | `/api/projects/{id}/auth-configs/{cfg_id}` | Delete role token |

### Testing
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/projects/{id}/tests/` | Create test campaign |
| POST | `/api/projects/{id}/tests/{cid}/start` | Start testing |
| GET | `/api/projects/{id}/tests/` | List campaigns |
| GET | `/api/projects/{id}/tests/{cid}` | Get campaign status |
| GET | `/api/projects/{id}/tests/{cid}/results` | Get test results |

### Vulnerabilities & Reports
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/projects/{id}/vulnerabilities/` | List vulnerabilities |
| GET | `/api/projects/{id}/vulnerabilities/summary` | Severity summary |
| GET | `/api/projects/{id}/vulnerabilities/{vid}` | Get vulnerability |
| PATCH | `/api/projects/{id}/vulnerabilities/{vid}` | Update status |
| DELETE | `/api/projects/{id}/vulnerabilities/{vid}` | Delete vulnerability |
| GET | `/api/projects/{id}/reports/campaigns/{cid}/json` | JSON report |
| GET | `/api/projects/{id}/reports/campaigns/{cid}/html` | HTML report |

---

## Usage Workflow

```
1. Register → Login → Get JWT token
2. Create a Project (target application URL)
3. Add Auth Configs (tokens for admin, user, guest roles)
4. Capture API Traffic (or import requests)
5. Create a Test Campaign
6. Start the Campaign → automated authorization testing
7. View Vulnerabilities and export Reports
```

---

## Running Tests

```bash
pytest
```

---

## Technology Stack

| Component | Technology |
|-----------|------------|
| Backend | FastAPI (Python 3.11+) |
| Database | PostgreSQL + SQLAlchemy ORM |
| Auth | JWT via python-jose + passlib |
| HTTP Client | httpx (async) |
| Migrations | Alembic |
| Containerization | Docker + Docker Compose |
| Testing | pytest |

---

## License

This project is for educational and authorized security testing purposes only.
