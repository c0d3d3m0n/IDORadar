from pydantic_settings import BaseSettings
from functools import lru_cache
import os


class Settings(BaseSettings):
    """Application configuration loaded from environment variables."""

    # Application
    app_name: str = "IDORadar"
    app_version: str = "1.0.0"
    debug: bool = False
    secret_key: str = "change-this-to-a-random-secret-key"
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 60

    # Database
    database_url: str = "postgresql://idoradar:idoradar_secret@localhost:5432/idoradar"

    # Server
    host: str = "0.0.0.0"
    port: int = 8000

    # Proxy
    proxy_host: str = "0.0.0.0"
    proxy_port: int = 8080

    # Logging
    log_level: str = "INFO"

    model_config = {"env_file": ".env", "env_file_encoding": "utf-8"}


@lru_cache()
def get_settings() -> Settings:
    return Settings()
