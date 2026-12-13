from __future__ import annotations

import argparse
import contextlib
import sys
from pathlib import Path

from . import __version__
from .git import GitError, install_hook, repo_root, scan_history, scan_staged
from .models import Severity
from .report import write_report
from .rules import ENTROPY_RULE, RULES, SENSITIVE_FILES
from .scanner import Scanner, ScanOptions, load_ignore

EXIT_CLEAN, EXIT_FOUND, EXIT_ERROR = 0, 1, 2

EPILOG = """\
examples:
  secretscan                         scan the current directory
  secretscan scan src/ config/       scan specific paths
  secretscan history                 scan every commit in the repository
  secretscan staged                  scan what is about to be committed
  secretscan install-hook            block commits that add secrets
  secretscan scan --format sarif -o results.sarif

exit codes: 0 = clean, 1 = secrets found, 2 = error
"""


def _common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-f",
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="report format (default: text)",
    )
    parser.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE")
    parser.add_argument(
        "-s",
        "--min-severity",
        default="low",
        metavar="LEVEL",
        help="only report findings at or above LEVEL: low, medium, high (default: low)",
    )
    parser.add_argument(
        "--fail-on",
        default="low",
        metavar="LEVEL",
        help="exit with 1 only for findings at or above LEVEL (default: low)",
    )
    parser.add_argument(
        "--entropy",
        action="store_true",
        help="also report long random-looking strings with no other context",
    )
    parser.add_argument(
        "-e",
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="skip paths matching GLOB (repeatable)",
    )
    parser.add_argument(
        "--disable-rule",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="turn a rule off (repeatable; see `secretscan rules`)",
    )
    parser.add_argument(
        "--no-default-excludes",
        action="store_true",
        help="also scan node_modules, .venv, dist, lock files and similar",
    )
    parser.add_argument(
        "--max-file-size",
        type=int,
        default=2048,
        metavar="KB",
        help="skip files larger than KB kilobytes (default: 2048)",
    )
    color = parser.add_mutually_exclusive_group()
    color.add_argument("--color", dest="color", action="store_true", default=None)
    color.add_argument("--no-color", dest="color", action="store_false")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secretscan",
        description="Find leaked passwords, API keys and private keys before they reach GitHub.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"secretscan {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    scan = sub.add_parser("scan", help="scan files and directories (default)")
    scan.add_argument("paths", nargs="*", default=["."], help="files or directories (default: .)")
    _common(scan)

    history = sub.add_parser("history", help="scan every commit in a git repository")
    history.add_argument("path", nargs="?", default=".", help="repository (default: .)")
    history.add_argument("--since", metavar="REF", help="only commits after REF, e.g. origin/main")
    _common(history)

    staged = sub.add_parser("staged", help="scan staged changes (used by the pre-commit hook)")
    staged.add_argument("path", nargs="?", default=".", help="repository (default: .)")
    _common(staged)

    hook = sub.add_parser("install-hook", help="install a git pre-commit hook")
    hook.add_argument("path", nargs="?", default=".", help="repository (default: .)")
    hook.add_argument("--force", action="store_true", help="replace an existing pre-commit hook")

    sub.add_parser("rules", help="list the detection rules")
    return parser


def _options(args: argparse.Namespace) -> ScanOptions:
    return ScanOptions(
        min_severity=Severity.parse(args.min_severity),
        entropy=args.entropy,
        max_file_size=args.max_file_size * 1024,
        excludes=args.exclude,
        use_default_excludes=not args.no_default_excludes,
        disabled_rules=set(args.disable_rule),
    )


def _print_rules() -> None:
    width = max(len(r.id) for r in [*RULES, ENTROPY_RULE])
    print(f"{'RULE':<{width}}  SEVERITY  DESCRIPTION")
    for rule in [*RULES, ENTROPY_RULE]:
        extra = "  (with --entropy)" if rule is ENTROPY_RULE else ""
        print(f"{rule.id:<{width}}  {str(rule.severity):<8}  {rule.description}{extra}")
    print(
        f"{'sensitive-file':<{width}}  {'varies':<8}  "
        f"Files that are secrets by name "
        f"({len(SENSITIVE_FILES)} patterns: .env, id_rsa, *.pem, ...)"
    )


def main(argv: list | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            with contextlib.suppress(ValueError, OSError):
                stream.reconfigure(encoding="utf-8", errors="replace")

    argv = list(sys.argv[1:] if argv is None else argv)
    known = {"scan", "history", "staged", "install-hook", "rules", "-h", "--help", "--version"}
    if not argv or argv[0] not in known:
        argv.insert(0, "scan")
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "rules":
            _print_rules()
            return EXIT_CLEAN
        if args.command == "install-hook":
            hook = install_hook(Path(args.path).resolve(), force=args.force)
            print(f"Installed pre-commit hook: {hook}")
            return EXIT_CLEAN

        options = _options(args)
        fail_on = Severity.parse(args.fail_on)
        if args.command == "scan":
            first = Path(args.paths[0])
            scanner = Scanner(options, load_ignore(first.resolve()))
            missing = [p for p in args.paths if not Path(p).exists()]
            if missing:
                parser.error(f"path not found: {', '.join(missing)}")
            findings = scanner.scan_paths(args.paths)
        else:
            root = repo_root(Path(args.path).resolve())
            scanner = Scanner(options, load_ignore(root))
            if args.command == "history":
                findings = scan_history(scanner, root, since=args.since)
            else:
                findings = scan_staged(scanner, root)
    except (GitError, ValueError) as error:
        print(f"secretscan: error: {error}", file=sys.stderr)
        return EXIT_ERROR

    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
            write_report(
                findings,
                fmt=args.format,
                files_scanned=scanner.files_scanned,
                output=handle,
                color=False,
            )
        print(f"Report written to {args.output} ({len(findings)} findings).", file=sys.stderr)
    else:
        write_report(
            findings, fmt=args.format, files_scanned=scanner.files_scanned, color=args.color
        )

    if args.command == "staged" and any(f.severity >= fail_on for f in findings):
        print(
            "\nCommit blocked by secretscan. Remove the secret, or allow-list it "
            "if it is a false positive.",
            file=sys.stderr,
        )
    return EXIT_FOUND if any(f.severity >= fail_on for f in findings) else EXIT_CLEAN


if __name__ == "__main__":
    raise SystemExit(main())
