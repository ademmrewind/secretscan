"""Allow-listing: ``.secretscanignore`` files and inline markers.

``.secretscanignore`` holds one entry per line:

* a path glob such as ``tests/fixtures/**`` or ``*.min.js``;
* a directory ending in ``/`` such as ``vendor/``;
* ``fingerprint:<id>`` to accept one specific finding (ids are printed by
  ``--format json`` and in the text report);
* ``rule:<rule-id>`` to switch a rule off for the whole project.

Blank lines and lines starting with ``#`` are ignored.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path

IGNORE_FILE = ".secretscanignore"
INLINE_MARKERS = ("secretscan:ignore", "pragma: allowlist secret", "gitleaks:allow")

DEFAULT_EXCLUDES = (
    ".git/",
    "node_modules/",
    ".venv/",
    "venv/",
    "env/",
    "__pycache__/",
    ".mypy_cache/",
    ".pytest_cache/",
    ".ruff_cache/",
    ".tox/",
    "dist/",
    "build/",
    ".next/",
    ".cache/",
    "coverage/",
    "*.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "poetry.lock",
    "uv.lock",
    "*.min.js",
    "*.map",
    "*.svg",
)


@dataclass
class IgnoreList:
    globs: list = field(default_factory=list)
    fingerprints: set = field(default_factory=set)
    rules: set = field(default_factory=set)

    @classmethod
    def load(cls, path: Path) -> IgnoreList:
        ignore = cls()
        if path.is_file():
            ignore.extend(path.read_text(encoding="utf-8", errors="replace").splitlines())
        return ignore

    def extend(self, entries) -> None:
        for raw in entries:
            entry = raw.strip()
            if not entry or entry.startswith("#"):
                continue
            if entry.startswith("fingerprint:"):
                self.fingerprints.add(entry.split(":", 1)[1].strip())
            elif entry.startswith("rule:"):
                self.rules.add(entry.split(":", 1)[1].strip())
            else:
                self.globs.append(entry.replace("\\", "/"))

    def path_ignored(self, path: str) -> bool:
        return matches_any(path, self.globs)


def matches_any(path: str, patterns) -> bool:
    """gitignore-flavoured matching on a ``/``-separated relative path."""
    path = path.replace("\\", "/")
    if path.startswith("./"):
        path = path[2:]
    parts = path.split("/")
    for pattern in patterns:
        anchored = pattern.startswith("/")
        pattern = pattern.lstrip("/")
        if pattern.endswith("/"):
            name = pattern.rstrip("/")
            dirs = parts[:-1]
            if anchored:
                if dirs and fnmatch.fnmatchcase("/".join(dirs[: name.count("/") + 1]), name):
                    return True
            elif any(fnmatch.fnmatchcase(d, name) for d in dirs) or (
                "/" in name and fnmatch.fnmatchcase(path, name + "/*")
            ):
                return True
            continue
        if "/" in pattern or anchored:
            if fnmatch.fnmatchcase(path, pattern):
                return True
            if pattern.endswith("/**") and path.startswith(pattern[:-3]):
                return True
            if pattern.startswith("**/") and fnmatch.fnmatchcase(path, pattern[3:]):
                return True
        elif fnmatch.fnmatchcase(parts[-1], pattern):
            return True
    return False


def has_inline_marker(line: str) -> bool:
    return any(marker in line for marker in INLINE_MARKERS)
