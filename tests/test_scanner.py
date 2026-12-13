from __future__ import annotations

import json

from conftest import join, rand

from secretscan import Scanner
from secretscan.cli import main
from secretscan.ignore import IgnoreList, matches_any


def token() -> str:
    return join("gh", "p_", rand(36))


def test_directory_scan_reports_path_and_line(make_tree):
    root = make_tree({"app/config.py": f"import os\n\nTOKEN = '{token()}'\n"})
    findings = Scanner().scan_paths([root])
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "github-token"
    assert finding.path.endswith("app/config.py")
    assert (finding.line, finding.column) == (3, 10)


def test_default_excludes_and_binaries(make_tree):
    root = make_tree(
        {
            "node_modules/pkg/index.js": f"const t = '{token()}'",
            "dist/bundle.js": f"const t = '{token()}'",
            "image.png": b"\x89PNG\0\0" + token().encode(),
            "src/ok.py": "print('hello')\n",
        }
    )
    scanner = Scanner()
    assert scanner.scan_paths([root]) == []
    assert scanner.files_scanned == 1


def test_sensitive_file_names(make_tree):
    root = make_tree({".env": "DEBUG=1\n", ".env.example": "KEY=\n", "deploy/id_rsa": "x"})
    rules = sorted((f.rule_id, f.path.rsplit("/", 1)[-1]) for f in Scanner().scan_paths([root]))
    assert rules == [("sensitive-file", ".env"), ("sensitive-file", "id_rsa")]


def test_ignore_file_globs_fingerprints_and_rules(make_tree):
    secret_line = f"PASSWORD = '{rand(20)}'\n"
    root = make_tree(
        {
            "fixtures/sample.py": f"T = '{token()}'\n",
            "app.py": secret_line,
            "jwt.txt": join("ey", "J", rand(20), ".ey", "J", rand(30), ".", rand(30)),
        }
    )
    first = Scanner().scan_paths([root])
    app = next(f for f in first if f.path.endswith("app.py"))

    ignore = IgnoreList()
    ignore.extend(["# comment", "fixtures/", f"fingerprint:{app.fingerprint}", "rule:jwt"])
    assert Scanner(ignore=ignore).scan_paths([root]) == []


def test_matches_any():
    assert matches_any("a/node_modules/x.js", ["node_modules/"])
    assert matches_any("src/app.min.js", ["*.min.js"])
    assert matches_any("tests/fixtures/a/b.txt", ["tests/fixtures/**"])
    assert matches_any("docs/a.md", ["/docs/"])
    assert not matches_any("src/docs.py", ["docs/"])


def test_cli_exit_codes_and_json(make_tree, capsys):
    clean = make_tree({"ok.py": "x = 1\n"})
    assert main(["scan", str(clean), "--no-color"]) == 0
    assert "No secrets found" in capsys.readouterr().out

    (clean / "bad.py").write_text(f"KEY = '{token()}'\n", encoding="utf-8")
    assert main(["scan", str(clean), "--format", "json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["findings"][0]["rule_id"] == "github-token"
    assert "*" in report["findings"][0]["secret"]


def test_cli_fail_on_threshold(make_tree):
    root = make_tree({"test_keys.py": f"stripe = '{join('sk', '_test_', rand(24))}'\n"})
    assert main(["scan", str(root), "--fail-on", "high", "--no-color"]) == 0
    assert main(["scan", str(root), "--no-color"]) == 1


def test_sarif_output(make_tree, tmp_path, capsys):
    root = make_tree({"src/a.py": f"KEY = '{token()}'\n"})
    out = tmp_path / "out.sarif"
    assert main([str(root), "--format", "sarif", "-o", str(out)]) == 1
    sarif = json.loads(out.read_text(encoding="utf-8"))
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0"
    assert run["tool"]["driver"]["rules"][0]["id"] == "github-token"
    result = run["results"][0]
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    capsys.readouterr()


def test_report_never_prints_full_secret(make_tree, capsys):
    secret = token()
    root = make_tree({"a.py": f"KEY = '{secret}'\n"})
    main([str(root), "--no-color"])
    out = capsys.readouterr().out
    assert secret not in out
    assert secret[:4] in out
