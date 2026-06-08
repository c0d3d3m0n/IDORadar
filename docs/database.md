# Database and Migrations

IDORadar uses SQLAlchemy ORM models with PostgreSQL as the intended database.

## Database Setup

The default local database URL is:

```text
postgresql://idoradar:idoradar_secret@localhost:5432/idoradar
```

Docker Compose starts a PostgreSQL service with:

- Database: `idoradar`
- User: `idoradar`
- Password: `idoradar_secret`

## Model Groups

Models are defined in `src/models/models.py`.

Primary tables:

- `users`
- `projects`
- `auth_configs`
- `captured_requests`
- `test_campaigns`
- `test_results`
- `vulnerabilities`
- `swagger_projects`
- `environment_variables`
- `swagger_test_executions`

## Main Relationships

- A user owns many projects.
- A project has auth configs, captured requests, and test campaigns.
- A campaign has test results and vulnerabilities.
- A vulnerability can reference a test result.
- Swagger-related models reference projects.

## Migrations

Alembic configuration exists:

- `alembic.ini`
- `migrations/env.py`
- `migrations/script.py.mako`
- `migrations/versions/`

At the time of writing, `migrations/versions/` contains only `.gitkeep`, so there are no actual migration revisions yet.

Generate an initial migration after the model state is finalized:

```powershell
alembic revision --autogenerate -m "initial schema"
```

Apply migrations:

```powershell
alembic upgrade head
```

## Development Table Creation

`src/api/main.py` currently calls:

```python
Base.metadata.create_all(bind=engine)
```

This can create tables during startup for development, but production and shared environments should rely on Alembic migrations.
