"""
Purpose: Central helpers for masking secrets and classifying high-risk strings before logging.
Input/Output: Accepts arbitrary nested Python values and returns log-safe copies.
Important invariants: This module must never modify original objects in place; masking favors false
positives over leaking a token into logs.
Debugging: If a secret appears in logs, add its key pattern here and rerun tests in debug mode.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any

SENSITIVE_KEYS = {
    "access_token",
    "authorization",
    "client_secret",
    "credential",
    "credentials",
    "passwd",
    "private_key",
    "refresh_token",
    "api_key",
    "apikey",
    "deployment_gate_token",
    "github_token",
    "openai_api_key",
    "password",
    "secret",
    "slack_webhook_url",
    "smtp_password",
    "security_watchdog_gate_token",
    "token",
}


# Key fragments that mark a value as secret wherever they appear in a normalized key name.
# Why this exists: exact key names missed variants such as ``githubToken`` or ``DB_PASSWORD_FILE``.
SENSITIVE_KEY_FRAGMENTS = (
    "token",
    "secret",
    "passw",
    "passphr",
    "passcode",
    "credential",
    "authorization",
    "cookie",
    "session",
    "privkey",
    "privatekey",
    "sshkey",
    "hmackey",
    "private_key",
    "connection_string",
    "database_url",
    "webhook_url",
    "apikey",
)

# Whole segments that mark a secret but are too short or ambiguous as substrings
# (``auth`` would otherwise hit ``author``).
SENSITIVE_KEY_SEGMENTS = frozenset(
    {"auth", "bearer", "jwt", "pwd", "pass", "cred", "creds", "dsn", "key", "keys", "excerpt"}
)

# Names that contain ``key`` but only carry grouping or lookup identifiers, never secrets.
NON_SECRET_KEY_NAMES = frozenset({"group_key", "groups_by_key", "sort_key", "cache_key"})

# Values shorter than this are fully hidden; longer ones keep at most a quarter as preview.
MASK_PREVIEW_MIN_LENGTH = 24

_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SEPARATORS = re.compile(r"[^a-z0-9]+")


def _normalize_key(key: Any) -> str:
    """Return a lower-case, underscore-separated key name for robust matching."""

    # NFKC folds fullwidth and other compatibility forms (for example fullwidth letters) to ASCII.
    text = _CAMEL_BOUNDARY.sub("_", unicodedata.normalize("NFKC", str(key)))
    return _SEPARATORS.sub("_", text.lower()).strip("_")


def is_sensitive_key(key: Any) -> bool:
    """Decide whether a mapping key names a secret-bearing value."""

    normalized = _normalize_key(key)
    if not normalized:
        return False
    if normalized in SENSITIVE_KEYS or normalized.replace("_", "") in SENSITIVE_KEYS:
        return True
    if any(fragment in normalized for fragment in SENSITIVE_KEY_FRAGMENTS):
        return True
    if normalized in NON_SECRET_KEY_NAMES:
        return False
    return any(segment in SENSITIVE_KEY_SEGMENTS for segment in normalized.split("_"))


def mask_string(value: str) -> str:
    """Return a placeholder that reveals no edge characters of short secret-like values."""

    if len(value) < MASK_PREVIEW_MIN_LENGTH:
        return "***"
    return f"{value[:3]}***{value[-3:]}"


def _mask_sensitive_item(value: Any) -> Any:
    """Mask one value stored under a sensitive key without guessing at its structure."""

    if isinstance(value, bool | int | float):
        # Counters and flags (for example ``secret_alert_count``) carry no secret material.
        return value
    if isinstance(value, str):
        return mask_string(value)
    return "***"


def mask_sensitive_values(value: Any) -> Any:
    """Recursively mask likely secrets while preserving structure for debugging."""

    if isinstance(value, Mapping):
        return {
            key: (
                _mask_sensitive_item(item_value)
                if item_value not in (None, "") and is_sensitive_key(key)
                else mask_sensitive_values(item_value)
            )
            for key, item_value in value.items()
        }
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [mask_sensitive_values(item) for item in value]
    return value
