"""Fields of OSV records that both the services and the cache repository read."""

from datetime import datetime
from typing import NamedTuple

from app.core.types import JsonObject


class Withdrawn(NamedTuple):
    at: datetime | None  # set only if the advisory is withdrawn
    invalid: bool  # there is a value, but it doesn't say when


def read_withdrawn(record: JsonObject) -> Withdrawn:
    """The only check of ``withdrawn``, so that the report and the cache can't disagree.

    An advisory is withdrawn only with a valid timestamp. Any other value must not hide a finding.
    """
    value = record.get("withdrawn")
    at = timestamp(value)
    return Withdrawn(at, invalid=value is not None and at is None)


def timestamp(value: object) -> datetime | None:
    """Parse an OSV RFC 3339 timestamp; must carry a timezone (OSV uses UTC 'Z')."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)  # 3.11+: accepts 'Z', truncates >6 digits
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None
