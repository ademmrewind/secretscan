"""Scanning what git knows: staged changes and the full commit history.

Only *added* lines are scanned. A secret that was committed and later deleted
is still in the history, which is exactly what ``history`` is for.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .scanner import Scanner, sort_findings

_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
# Diff content lines always start with +, -, space or @, so this cannot collide.
_COMMIT_MARK = "secretscan-commit:"


class GitError(RuntimeError):
    pass


def run_git(args: list, cwd: Path) -> str:
    try:
        result = subprocess.run(
            ["git", *args],
            cwd=cwd,
            capture_output=True,
            check=False,
        )
    except FileNotFoundError:
        raise GitError("git is not installed or not on PATH") from None
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", "replace").strip()
        raise GitError(message or f"git {' '.join(args)} failed")
    return result.stdout.decode("utf-8", "replace")


def repo_root(path: Path) -> Path:
    return Path(run_git(["rev-parse", "--show-toplevel"], path).strip())


@dataclass
class FileChunk:
    path: str
    commit: str | None
    lines: list = field(default_factory=list)
    numbers: list = field(default_factory=list)
    new_file: bool = False


def parse_diff(output: str) -> Iterator:
    """Turn ``git diff``/``git log -p`` output (``-U0``) into added-line chunks."""
    commit: str | None = None
    chunk: FileChunk | None = None
    new_file = False
    number = 0
    for line in output.splitlines():
        if line.startswith(_COMMIT_MARK):
            if chunk:
                yield chunk
                chunk = None
            commit = line[len(_COMMIT_MARK) :].strip()
            continue
        if line.startswith("diff --git "):
            if chunk:
                yield chunk
            chunk = None
            new_file = False
            continue
        if line.startswith("new file mode"):
            new_file = True
            continue
        if line.startswith("+++ "):
            target = line[4:]
            if target == "/dev/null":
                chunk = None
                continue
            path = target[2:] if target.startswith("b/") else target
            chunk = FileChunk(path=_unquote(path), commit=commit, new_file=new_file)
            continue
        if chunk is None:
            continue
        hunk = _HUNK.match(line)
        if hunk:
            number = int(hunk.group(1))
            continue
        if line.startswith("+"):
            chunk.lines.append(line[1:])
            chunk.numbers.append(number)
            number += 1
        elif line.startswith(" "):
            number += 1
    if chunk:
        yield chunk


def _unquote(path: str) -> str:
    if len(path) >= 2 and path[0] == path[-1] == '"':
        inner = path[1:-1]
        try:
            return (
                inner.encode("latin-1").decode("unicode_escape").encode("latin-1").decode("utf-8")
            )
        except (UnicodeDecodeError, UnicodeEncodeError):
            return inner
    return path


def _scan_chunks(scanner: Scanner, chunks: Iterator) -> list:
    findings: list = []
    seen: set = set()
    for chunk in chunks:
        if scanner.is_excluded(chunk.path):
            continue
        candidates = []
        if chunk.new_file:
            named = scanner.check_file_name(chunk.path, commit=chunk.commit)
            if named:
                candidates.append(named)
        if chunk.lines:
            scanner.files_scanned += 1
            candidates.extend(
                scanner.scan_text(
                    "\n".join(chunk.lines),
                    chunk.path,
                    commit=chunk.commit,
                    line_numbers=chunk.numbers,
                )
            )
        for finding in candidates:
            # The same secret often shows up in many commits; report it once,
            # at the newest commit that adds it (git log runs newest first).
            if finding.fingerprint in seen:
                continue
            seen.add(finding.fingerprint)
            findings.append(finding)
    return findings


def scan_staged(scanner: Scanner, cwd: Path) -> list:
    output = run_git(
        ["diff", "--cached", "--no-color", "--no-ext-diff", "-U0", "--diff-filter=ACMR"], cwd
    )
    return sort_findings(_scan_chunks(scanner, parse_diff(output)))


def scan_history(scanner: Scanner, cwd: Path, *, since: str | None = None) -> list:
    args = [
        "log",
        "-p",
        "--all",
        "--no-color",
        "--no-ext-diff",
        "-U0",
        "--diff-filter=ACMR",
        f"--format={_COMMIT_MARK}%H",
    ]
    if since:
        args.append(f"{since}..HEAD")
    output = run_git(args, cwd)
    return sort_findings(_scan_chunks(scanner, parse_diff(output)))


HOOK_SCRIPT = """#!/bin/sh
# Installed by secretscan: blocks commits that add secrets.
# Bypass once (not recommended): git commit --no-verify
if command -v secretscan >/dev/null 2>&1; then
  exec secretscan staged
fi
exec python -m secretscan staged
"""


def install_hook(cwd: Path, *, force: bool = False) -> Path:
    hooks = Path(run_git(["rev-parse", "--git-path", "hooks"], cwd).strip())
    if not hooks.is_absolute():
        hooks = cwd / hooks
    hooks.mkdir(parents=True, exist_ok=True)
    hook = hooks / "pre-commit"
    if hook.exists() and not force:
        existing = hook.read_text(encoding="utf-8", errors="replace")
        if "secretscan" not in existing:
            raise GitError(f"{hook} already exists; re-run with --force to replace it")
    with open(hook, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(HOOK_SCRIPT)
    hook.chmod(0o755)
    return hook
