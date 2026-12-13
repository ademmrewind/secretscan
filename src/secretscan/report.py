from __future__ import annotations

import json
import os
import sys
from collections import Counter
from typing import TextIO

from . import __version__
from .models import Finding, Severity
from .rules import RULES, SENSITIVE_FILES

_COLORS = {
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[1;33m",
    Severity.LOW: "\033[1;36m",
}
DIM = "\033[2m"
BOLD = "\033[1m"
GREEN = "\033[1;32m"
RESET = "\033[0m"


def use_color(stream: TextIO, requested) -> bool:
    if requested is not None:
        return requested
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return hasattr(stream, "isatty") and stream.isatty()


def render_text(findings: list, *, files_scanned: int, color: bool) -> str:
    def paint(code: str, text: str) -> str:
        return f"{code}{text}{RESET}" if color else text

    out: list = []
    for f in findings:
        label = paint(_COLORS[f.severity], f"{str(f.severity).upper():<6}")
        location = f.path if f.line == 0 else f"{f.path}:{f.line}:{f.column}"
        out.append(f"{label} {paint(BOLD, f.rule_id)}  {location}")
        detail = f.description
        if f.commit:
            detail += f"  (commit {f.commit[:10]})"
        out.append(f"       {detail}")
        if f.line:
            out.append(f"       {paint(DIM, f.redacted_line)}")
        out.append(f"       {paint(DIM, 'fingerprint:' + f.fingerprint)}")
        out.append("")

    noun = "file" if files_scanned == 1 else "files"
    if not findings:
        out.append(paint(GREEN, f"✓ No secrets found in {files_scanned} {noun}."))
    else:
        counts = Counter(f.severity for f in findings)
        parts = [
            paint(_COLORS[s], f"{counts[s]} {str(s)}")
            for s in (Severity.HIGH, Severity.MEDIUM, Severity.LOW)
            if counts[s]
        ]
        total = len(findings)
        out.append(
            f"✗ {total} potential secret{'s' if total != 1 else ''} in "
            f"{files_scanned} {noun} ({', '.join(parts)})."
        )
        out.append(
            paint(
                DIM,
                "  False positive? Add `# secretscan:ignore` to the line, or its "
                "fingerprint:<id> to .secretscanignore.",
            )
        )
    return "\n".join(out) + "\n"


def render_json(findings: list, *, files_scanned: int) -> str:
    return (
        json.dumps(
            {
                "tool": "secretscan",
                "version": __version__,
                "files_scanned": files_scanned,
                "findings": [f.to_dict() for f in findings],
            },
            indent=2,
        )
        + "\n"
    )


_SARIF_LEVEL = {Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note"}


def render_sarif(findings: list, *, files_scanned: int) -> str:
    """SARIF 2.1.0, accepted by GitHub code scanning (Security tab)."""
    descriptions = {rule.id: (rule.description, rule.severity) for rule in RULES}
    descriptions.setdefault("high-entropy-string", ("High-entropy string", Severity.LOW))
    descriptions["sensitive-file"] = (
        "Sensitive file committed",
        max(s for _, _, s in SENSITIVE_FILES),
    )
    used = sorted({f.rule_id for f in findings})
    rules = [
        {
            "id": rule_id,
            "name": rule_id,
            "shortDescription": {"text": descriptions.get(rule_id, (rule_id,))[0]},
            "defaultConfiguration": {
                "level": _SARIF_LEVEL[descriptions.get(rule_id, (None, Severity.MEDIUM))[1]]
            },
        }
        for rule_id in used
    ]
    results = []
    for f in findings:
        region = {"startLine": max(f.line, 1)}
        if f.column:
            region["startColumn"] = f.column
        result = {
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.description}: {f.redacted}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.path},
                        "region": region,
                    }
                }
            ],
            "partialFingerprints": {"secretscan/v1": f.fingerprint},
        }
        if f.commit:
            result["properties"] = {"commit": f.commit}
        results.append(result)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "secretscan",
                        "version": __version__,
                        "informationUri": "https://github.com/ademmrewind/secretscan",
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {"filesScanned": files_scanned},
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def write_report(
    findings: list,
    *,
    fmt: str,
    files_scanned: int,
    output=None,
    color=None,
) -> None:
    stream = output or sys.stdout
    if fmt == "json":
        text = render_json(findings, files_scanned=files_scanned)
    elif fmt == "sarif":
        text = render_sarif(findings, files_scanned=files_scanned)
    else:
        text = render_text(findings, files_scanned=files_scanned, color=use_color(stream, color))
    stream.write(text)


__all__ = ["Finding", "render_json", "render_sarif", "render_text", "write_report"]
