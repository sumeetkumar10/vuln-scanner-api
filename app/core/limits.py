"""Limits on parsing one manifest. The values here are the defaults of the settings."""

from dataclasses import dataclass


@dataclass(frozen=True)
class ParseLimits:
    # Counted before deduplication. The largest real lockfile we checked has about 5,300. A 2 MiB
    # requirements.txt with 5,000 packages has room for about 24,000 sha256 hashes.
    max_entries: int = 30_000
    # Characters in a requirements.txt line after joining continuations: about 380 sha256 hashes.
    max_line_length: int = 32_768
    # Warnings stored per scan. The few warnings about the whole scan are kept above it.
    max_warnings: int = 100


# Characters in an OSV advisory id. PostgreSQL allows 2704 bytes per index row, and the longest rows
# with an id have 4 * 255 bytes of text. Real ids have about 20 characters.
MAX_ADVISORY_ID_LENGTH = 255
