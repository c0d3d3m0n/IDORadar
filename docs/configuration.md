# Configuration

Configuration is loaded by `src/core/config.py` using `pydantic-settings`.

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `APP_NAME` | `IDORadar` | Application name. |
| `APP_VERSION` | `1.0.0` | Application version. |
| `DEBUG` | `false` | Boolean debug flag. Must be `true` or `false`. |
| `SECRET_KEY` | `change-this-to-a-random-secret-key` | JWT signing secret. Change outside development. |
| `ALGORITHM` | `HS256` | JWT signing algorithm. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `60` | JWT token lifetime. |
| `DATABASE_URL` | PostgreSQL localhost URL | SQLAlchemy database URL. |
| `HOST` | `0.0.0.0` | API host. |
| `PORT` | `8000` | API port. |
| `PROXY_HOST` | `0.0.0.0` | Placeholder proxy host setting. |
| `PROXY_PORT` | `8080` | Placeholder proxy port setting. |
| `LOG_LEVEL` | `INFO` | Python logging level. |

## Database URL Examples

Local PostgreSQL:

```text
DATABASE_URL=postgresql://idoradar:idoradar_secret@localhost:5432/idoradar
```

Docker Compose API service:

```text
DATABASE_URL=postgresql://idoradar:idoradar_secret@db:5432/idoradar
```

## Production Configuration Notes

- Replace `SECRET_KEY` with a long random value.
- Restrict CORS origins in `src/api/main.py`.
- Do not commit real `.env` secrets.
- Use migrations instead of relying on `Base.metadata.create_all`.
- Configure a production ASGI server setup, such as Uvicorn workers behind a reverse proxy.
