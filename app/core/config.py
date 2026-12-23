from functools import lru_cache

import httpx
from pydantic import Field, PositiveInt
from pydantic_settings import BaseSettings, SettingsConfigDict

from app import __version__
from app.core.limits import ParseLimits

# An issue usually has at most two ids (GHSA and PYSEC). The third leaves room for more copies and
# for withdrawn advisories, which OSV lists but which never become findings.
ADVISORY_IDS_PER_FINDING = 3


def _default_user_agent() -> str:
    return f"vuln-scanner-api/{__version__} (OSV dependency scanner; httpx/{httpx.__version__})"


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
    osv_total_timeout: float = Field(default=60.0, gt=0)  # overall deadline per client call
    osv_max_retries: int = Field(default=3, ge=0)
    osv_backoff_base: float = Field(default=0.5, ge=0)
    osv_backoff_max: float = Field(default=8.0, ge=0)
    osv_retry_after_max: float = Field(default=30.0, ge=0)
    osv_detail_concurrency: PositiveInt = 10
    osv_batch_size: int = Field(default=1000, ge=1, le=1000)
    osv_max_pages: PositiveInt = 50
    # Size of one response, after decompression. A batch over it fails the scan; an advisory over it
    # is reported as UNKNOWN. 30,000 matches (the most a scan can have) take about 2.3 MB, and the
    # largest real advisory we have seen has 13 KB.
    osv_max_batch_bytes: PositiveInt = 8 * 1024 * 1024
    osv_max_advisory_bytes: PositiveInt = 2 * 1024 * 1024
    osv_user_agent: str = Field(default_factory=_default_user_agent)
    # Human-readable advisory page linked from each finding ({id} is the OSV id).
    osv_vuln_url_template: str = "https://osv.dev/vulnerability/{id}"

    # Limit for the uploaded file. Request bodies over
    # max_upload_bytes + multipart_overhead_bytes (boundaries, part headers, the
    # optional format field) are rejected by the middleware: by Content-Length before
    # the body is read, or (chunked uploads) as soon as the bytes received pass it.
    max_upload_bytes: PositiveInt = 2 * 1024 * 1024
    multipart_overhead_bytes: int = Field(default=64 * 1024, ge=0)
    max_dependencies_per_scan: PositiveInt = 5000
    # Limits while parsing; see ParseLimits for why these values.
    max_manifest_entries: PositiveInt = ParseLimits.max_entries
    max_requirement_line_length: PositiveInt = ParseLimits.max_line_length
    max_warnings_per_scan: PositiveInt = ParseLimits.max_warnings
    # Findings after alias deduplication. A scan over it fails; findings are never left out.
    max_findings_per_scan: PositiveInt = 10_000

    @property
    def max_advisory_matches_per_scan(self) -> int:
        """How many (package, advisory id) pairs OSV may list before the scan is stopped.

        Checked before any details are fetched, so before ids of the same issue can be merged. It is
        derived, so that it can't be set below the findings limit.
        """
        return self.max_findings_per_scan * ADVISORY_IDS_PER_FINDING

    @property
    def parse_limits(self) -> ParseLimits:
        return ParseLimits(
            max_entries=self.max_manifest_entries,
            max_line_length=self.max_requirement_line_length,
            max_warnings=self.max_warnings_per_scan,
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()
