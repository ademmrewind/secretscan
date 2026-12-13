from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            raise ValueError(f"unknown severity: {value!r} (use low, medium or high)") from None

    def __str__(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Finding:
    """A single suspected secret."""

    rule_id: str
    description: str
    severity: Severity
    path: str
    line: int
    column: int
    secret: str = field(repr=False)
    line_text: str = field(repr=False, default="")
    commit: str | None = None

    @property
    def fingerprint(self) -> str:
        """Stable id used to allow-list a finding without exposing the secret.

        The line number is left out on purpose so the fingerprint survives
        unrelated edits above the secret.
        """
        raw = "\0".join((self.rule_id, self.path, self.secret))
        return hashlib.sha256(raw.encode("utf-8", "surrogateescape")).hexdigest()[:16]

    @property
    def redacted(self) -> str:
        # A PEM header only says a key is there; the key itself is below it.
        if self.secret.startswith("-----BEGIN"):
            return self.secret
        return redact(self.secret)

    @property
    def redacted_line(self) -> str:
        text = self.line_text.strip()
        if self.secret and self.secret in text:
            text = text.replace(self.secret, self.redacted)
        if len(text) > 160:
            text = text[:157] + "..."
        return text

    def to_dict(self) -> dict:
        data = {
            "rule_id": self.rule_id,
            "description": self.description,
            "severity": str(self.severity),
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "secret": self.redacted,
            "fingerprint": self.fingerprint,
        }
        if self.commit:
            data["commit"] = self.commit
        return data


def redact(secret: str) -> str:
    """Keep just enough of a secret to recognise it, never enough to use it."""
    if len(secret) <= 8:
        return "*" * len(secret)
    keep = 4 if len(secret) >= 16 else 2
    return secret[:keep] + "*" * min(len(secret) - 2 * keep, 24) + secret[-keep:]
