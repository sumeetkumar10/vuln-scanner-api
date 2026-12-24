"""Helpers for text that comes from uploads."""

import re

from app.core.redact import redact_urls

# PostgreSQL text can't hold NUL, and a lone surrogate can't be encoded as UTF-8.
_UNSTORABLE_RE = re.compile("[\x00\ud800-\udfff]")
UNSTORABLE = "contains a NUL character or a lone surrogate"


def is_storable(text: str) -> bool:
    return _UNSTORABLE_RE.search(text) is None


def shorten(text: str, limit: int = 200) -> str:
    """Cut text that is echoed in a message. Never use it on stored names or versions.

    Credentials in URLs are redacted first: a URL cut before its "@" would still show them.
    """
    text = redact_urls(text)
    return text if len(text) <= limit else f"{text[:limit]}..."
