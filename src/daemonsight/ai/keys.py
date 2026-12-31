"""The API keys: `<data_dir>/ai/<provider>.key`, mode 0600 in a 0700 folder, written atomically. A key is never in the database, a page, an
event or a log line, and never shown again once saved. Backups carry the files, like the other secrets."""

from __future__ import annotations

import re
from pathlib import Path

from ..remote import store as remote_store

NAMES = {"claude": "Claude", "openai": "OpenAI", "gemini": "Gemini"}        # the providers that need a key
KEY_FILE_RE = re.compile(r"^ai/(claude|openai|gemini)\.key$")
KEY_RE = re.compile(r"[\x21-\x7e]{16,400}")


def path(data_dir, provider: str) -> Path:
    if provider not in NAMES:
        raise ValueError("unknown provider")
    return Path(data_dir) / "ai" / f"{provider}.key"


def clean(raw: str | None) -> str:
    key = (raw or "").strip()
    if not KEY_RE.fullmatch(key):
        raise ValueError("That does not look like an API key. Copy it whole, without spaces.")
    return key


def read(data_dir, provider: str) -> str | None:
    try:
        key = path(data_dir, provider).read_text().strip()
    except (OSError, ValueError):
        return None
    return key if KEY_RE.fullmatch(key) else None


def write(data_dir, provider: str, raw: str) -> None:
    remote_store.write_secret(path(data_dir, provider), clean(raw) + "\n")


def delete(data_dir, provider: str) -> bool:
    try:
        path(data_dir, provider).unlink()
        return True
    except OSError:
        return False


def key_files(data_dir) -> dict[str, Path]:
    """Every saved key as the name a backup stores it under."""
    return {f"ai/{p}.key": f for p in NAMES if (f := path(data_dir, p)).is_file()}


def member_path(data_dir, member: str) -> Path | None:
    m = KEY_FILE_RE.match(member)
    return path(data_dir, m[1]) if m else None
