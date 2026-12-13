from __future__ import annotations

import math
import re
from collections import Counter


def shannon_entropy(value: str) -> float:
    """Bits of entropy per character. Random base64 scores ~6, English ~3."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum(n / length * math.log2(n / length) for n in counts.values())


_PLACEHOLDER_WORDS = (
    "example",
    "sample",
    "dummy",
    "changeme",
    "change_me",
    "change-me",
    "placeholder",
    "your_",
    "your-",
    "yourpassword",
    "replace",
    "redacted",
    "insert",
    "xxxxxx",
    "******",
    "<",
    "${",
    "{{",
    "%(",
    "process.env",
    "os.environ",
    "getenv",
    "env(",
    "settings.",
    "config.",
)

_REPEATED = re.compile(r"^(.)\1+$")
# Code rather than a literal: calls, indexing, f-string or template braces.
_CODE_CHARS = re.compile(r"[(){}\[\]]")
# Python entry points and dotted module paths such as ``pkg.cli:main``.
_MODULE_PATH = re.compile(r"^[a-z_][\w]*(?:\.[\w]+)+(?::[\w.]+)?$")
PLAIN_NAME = re.compile(r"^[A-Za-z_]+$")
# File system paths (``PWD=/home/deploy`` in sudo logs, ``key_file: ~/.ssh/id``).
_PATH = re.compile(r"^(?:~?/|\.{1,2}/|[A-Za-z]:\\)[\w.\-/\\]*$")
# Word-only slugs such as ``new-password`` or ``X-Hub-Signature``: HTML
# attributes, header names and CSS selectors, not credentials.
_SLUG = re.compile(r"^[A-Za-z]+(?:[-_][A-Za-z]+)+$")
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+(?:\(\))?$")


def looks_like_placeholder(value: str) -> bool:
    """True for values that are clearly not real secrets."""
    lowered = value.lower()
    if any(word in lowered for word in _PLACEHOLDER_WORDS):
        return True
    if _REPEATED.match(value):
        return True
    if _CODE_CHARS.search(value) or _MODULE_PATH.match(value) or _SLUG.match(value):
        return True
    if "?." in value or "!." in value:
        return True
    if _PATH.match(value):
        return True
    # Attribute access such as ``self.password`` or ``request.form.get()``.
    if _IDENTIFIER.match(value):
        return True
    return lowered in {"password", "passwd", "secret", "token", "null", "none", "true", "false"}
