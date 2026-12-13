from __future__ import annotations

import os
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .ignore import DEFAULT_EXCLUDES, IGNORE_FILE, IgnoreList, has_inline_marker, matches_any
from .models import Finding, Severity
from .rules import ENTROPY_RULE, RULES, SENSITIVE_FILES, Rule

BINARY_SNIFF = 8192


@dataclass
class ScanOptions:
    min_severity: Severity = Severity.LOW
    entropy: bool = False
    max_file_size: int = 2 * 1024 * 1024
    excludes: list = field(default_factory=list)
    use_default_excludes: bool = True
    disabled_rules: set = field(default_factory=set)
    check_file_names: bool = True


class Scanner:
    """Runs every rule over text, files, directories or git diffs."""

    def __init__(self, options: ScanOptions | None = None, ignore: IgnoreList | None = None):
        self.options = options or ScanOptions()
        self.ignore = ignore or IgnoreList()
        rules = list(RULES)
        if self.options.entropy:
            rules.append(ENTROPY_RULE)
        disabled = set(self.options.disabled_rules) | self.ignore.rules
        self.rules: list = [r for r in rules if r.id not in disabled]
        self.files_scanned = 0

    # ------------------------------------------------------------------ text
    def scan_text(
        self,
        text: str,
        path: str,
        *,
        commit: str | None = None,
        line_numbers: Iterable[int] | None = None,
    ) -> list:
        """Scan ``text``. ``line_numbers`` maps each line to its real number
        (used for diffs, where only added lines are passed in)."""
        findings: list = []
        numbers = iter(line_numbers) if line_numbers is not None else None
        lines = text.splitlines()
        private_key_open = False
        for index, line in enumerate(lines):
            number = next(numbers) if numbers is not None else index + 1
            if private_key_open:
                if "-----END" in line:
                    private_key_open = False
                continue
            if has_inline_marker(line):
                continue
            for finding in self._scan_line(line, path, number, commit):
                findings.append(finding)
                if finding.rule_id == "private-key" and "-----END" not in line[finding.column :]:
                    private_key_open = True
        return findings

    def _scan_line(self, line: str, path: str, number: int, commit: str | None) -> Iterator:
        lowered = line.lower()
        claimed: list = []
        for rule in self.rules:
            if rule.severity < self.options.min_severity:
                continue
            if rule.keywords and not any(k in lowered for k in rule.keywords):
                continue
            for match in rule.pattern.finditer(line):
                secret = rule.secret_of(match)
                start, end = rule.span_of(match)
                if any(start < e and s < end for s, e in claimed):
                    continue  # a more specific rule already reported this text
                if not rule.accepts(match):
                    continue
                finding = Finding(
                    rule_id=rule.id,
                    description=rule.description,
                    severity=rule.severity,
                    path=path,
                    line=number,
                    column=start + 1,
                    secret=secret,
                    line_text=line,
                    commit=commit,
                )
                if finding.fingerprint in self.ignore.fingerprints:
                    continue
                claimed.append((start, end))
                yield finding

    # ----------------------------------------------------------------- files
    def check_file_name(self, path: str, commit: str | None = None) -> Finding | None:
        if not self.options.check_file_names or "sensitive-file" in self.rules_disabled:
            return None
        normalized = path.replace("\\", "/")
        for pattern, description, severity in SENSITIVE_FILES:
            if severity < self.options.min_severity:
                continue
            if pattern.search(normalized):
                finding = Finding(
                    rule_id="sensitive-file",
                    description=description,
                    severity=severity,
                    path=normalized,
                    line=0,
                    column=0,
                    secret=normalized.rsplit("/", 1)[-1],
                    commit=commit,
                )
                if finding.fingerprint in self.ignore.fingerprints:
                    return None
                return finding
        return None

    @property
    def rules_disabled(self) -> set:
        return set(self.options.disabled_rules) | self.ignore.rules

    def is_excluded(self, relative: str) -> bool:
        patterns = list(self.options.excludes)
        if self.options.use_default_excludes:
            patterns.extend(DEFAULT_EXCLUDES)
        return matches_any(relative, patterns) or self.ignore.path_ignored(relative)

    def scan_file(self, file: Path, display: str) -> list:
        findings: list = []
        named = self.check_file_name(display)
        if named:
            findings.append(named)
        try:
            if file.stat().st_size > self.options.max_file_size:
                return findings
            data = file.read_bytes()
        except OSError:
            return findings
        if b"\0" in data[:BINARY_SNIFF]:
            return findings
        self.files_scanned += 1
        text = data.decode("utf-8", errors="replace")
        findings.extend(self.scan_text(text, display))
        return findings

    def scan_paths(self, paths: Iterable) -> list:
        findings: list = []
        for target in paths:
            target = Path(target)
            if target.is_file():
                findings.extend(self.scan_file(target, target.as_posix()))
                continue
            for file, relative in walk(target):
                if self.is_excluded(relative):
                    continue
                display = relative if target == Path(".") else (target / relative).as_posix()
                findings.extend(self.scan_file(file, display))
        return sort_findings(findings)


def walk(root: Path) -> Iterator:
    """Yield ``(path, relative_posix)`` for every file, skipping symlinked dirs."""
    for directory, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not os.path.islink(os.path.join(directory, d)))
        for name in sorted(filenames):
            full = Path(directory, name)
            if full.is_symlink():
                continue
            yield full, full.relative_to(root).as_posix()


def sort_findings(findings: list) -> list:
    return sorted(findings, key=lambda f: (-f.severity, f.path, f.line, f.column))


def load_ignore(root: Path) -> IgnoreList:
    root = root if root.is_dir() else root.parent
    return IgnoreList.load(root / IGNORE_FILE)


__all__ = ["Rule", "ScanOptions", "Scanner", "load_ignore", "sort_findings"]
