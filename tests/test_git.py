from __future__ import annotations

import shutil
import subprocess

import pytest
from conftest import join, rand

from secretscan import Scanner
from secretscan.cli import main
from secretscan.git import install_hook, parse_diff, scan_history, scan_staged

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


def git(repo, *args):
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    git(tmp_path, "config", "user.email", "test@example.invalid")
    git(tmp_path, "config", "user.name", "Test")
    git(tmp_path, "config", "commit.gpgsign", "false")
    return tmp_path


def token() -> str:
    return join("gh", "p_", rand(36))


def test_parse_diff_tracks_added_line_numbers():
    diff = (
        "diff --git a/x.py b/x.py\n"
        "--- a/x.py\n"
        "+++ b/x.py\n"
        "@@ -3,0 +4,2 @@\n"
        "+first\n"
        "+second\n"
        "@@ -10 +12 @@\n"
        "-old\n"
        "+new\n"
    )
    [chunk] = list(parse_diff(diff))
    assert chunk.path == "x.py"
    assert chunk.lines == ["first", "second", "new"]
    assert chunk.numbers == [4, 5, 12]


def test_history_finds_deleted_secret(repo):
    secret = token()
    (repo / "config.py").write_text(f"x = 1\nTOKEN = '{secret}'\n", encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "add config")
    (repo / "config.py").write_text("x = 1\n", encoding="utf-8")
    git(repo, "commit", "-q", "-am", "remove token")

    # Gone from the working tree...
    assert Scanner().scan_paths([repo]) == []
    # ...but still in history.
    [finding] = scan_history(Scanner(), repo)
    assert finding.rule_id == "github-token"
    assert finding.path == "config.py"
    assert finding.line == 2
    assert finding.commit and len(finding.commit) == 40


def test_staged_only_sees_the_index(repo):
    (repo / "a.py").write_text("print(1)\n", encoding="utf-8")
    git(repo, "add", ".")
    assert scan_staged(Scanner(), repo) == []

    (repo / "a.py").write_text(f"print(1)\nKEY = '{token()}'\n", encoding="utf-8")
    assert scan_staged(Scanner(), repo) == []  # not staged yet
    git(repo, "add", ".")
    [finding] = scan_staged(Scanner(), repo)
    assert (finding.path, finding.line) == ("a.py", 2)


def test_staged_flags_new_env_file(repo):
    (repo / ".env").write_text("DEBUG=1\n", encoding="utf-8")
    git(repo, "add", ".env")
    [finding] = scan_staged(Scanner(), repo)
    assert finding.rule_id == "sensitive-file"


def test_install_hook(repo):
    hook = install_hook(repo)
    assert hook.name == "pre-commit"
    assert "secretscan staged" in hook.read_text(encoding="utf-8")
    # Re-installing over our own hook is fine; over someone else's is not.
    install_hook(repo)
    hook.write_text("#!/bin/sh\necho custom\n", encoding="utf-8")
    with pytest.raises(Exception, match="already exists"):
        install_hook(repo)
    install_hook(repo, force=True)


def test_cli_history_and_errors(repo, tmp_path_factory, capsys):
    (repo / "a.py").write_text(f"KEY = '{token()}'\n", encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "oops")
    assert main(["history", str(repo), "--no-color"]) == 1
    assert "commit" in capsys.readouterr().out

    not_a_repo = tmp_path_factory.mktemp("plain")
    assert main(["history", str(not_a_repo)]) == 2
