import logging
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)


class Settings(BaseSettings):
    MCP_GUARD_SECRET_KEY: str = ""
    MCP_GUARD_ALGORITHM: str = "HS256"
    MCP_GUARD_PROXY_URL: str = ""
    MCP_GUARD_JWKS_URL: str = ""
    MCP_GUARD_JWKS_CACHE_TTL_SECONDS: float = 3600.0
    MCP_GUARD_JWKS_REFRESH_COOLDOWN_SECONDS: float = 30.0
    MCP_GUARD_JWKS_MAX_REFRESH_ATTEMPTS: int = 3
    MCP_GUARD_MAX_REQUESTS: int = 10
    MCP_GUARD_WINDOW_SECONDS: float = 60.0
    MCP_GUARD_EXCLUDE_PATHS: list[str] = ["/healthcheck"]

    model_config = SettingsConfigDict(
        env_prefix="",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache()
def get_settings() -> Settings:
    return Settings()
