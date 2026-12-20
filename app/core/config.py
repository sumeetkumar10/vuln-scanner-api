from functools import lru_cache

from pydantic import Field, PositiveInt
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "vuln-scanner-api"
    log_level: str = "INFO"

    database_url: str = "postgresql+asyncpg://vuln:vuln@localhost:5432/vuln_scanner"
    db_echo: bool = False

    osv_base_url: str = "https://api.osv.dev"
    osv_connect_timeout: float = Field(default=5.0, gt=0)
    osv_read_timeout: float = Field(default=20.0, gt=0)
    osv_write_timeout: float = Field(default=10.0, gt=0)
    osv_pool_timeout: float = Field(default=5.0, gt=0)
    osv_max_retries: int = Field(default=3, ge=0)
    osv_backoff_base: float = Field(default=0.5, ge=0)
    osv_backoff_max: float = Field(default=8.0, ge=0)
    osv_detail_concurrency: PositiveInt = 10
    osv_batch_size: int = Field(default=1000, ge=1, le=1000)

    max_upload_bytes: PositiveInt = 2 * 1024 * 1024
    max_dependencies_per_scan: PositiveInt = 5000


@lru_cache
def get_settings() -> Settings:
    return Settings()
