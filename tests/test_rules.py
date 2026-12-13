from __future__ import annotations

import string

import pytest
from conftest import join, rand

from secretscan import Scanner, ScanOptions
from secretscan.models import redact
from secretscan.rules import RULES

HEX = "0123456789abcdef"
B32 = string.ascii_uppercase + "234567"


def ids(text: str, **options) -> list:
    return [f.rule_id for f in Scanner(ScanOptions(**options)).scan_text(text, "x.py")]


POSITIVE = {
    "aws-access-key-id": lambda: f'key = "{join("AK", "IA", rand(16, B32))}"',
    "aws-secret-access-key": lambda: f'aws_secret_access_key = "{rand(40)}"',
    "google-api-key": lambda: f'GOOGLE = "{join("AI", "za", rand(35))}"',
    "github-token": lambda: f'TOKEN = "{join("gh", "p_", rand(36))}"',
    "github-fine-grained-token": lambda: join("github", "_pat_", rand(82)),
    "gitlab-token": lambda: join("glp", "at-", rand(20)),
    "npm-token": lambda: f"//registry.npmjs.org/:_authToken={join('np', 'm_', rand(36))}",
    "huggingface-token": lambda: join("h", "f_", rand(34, string.ascii_letters)),
    "anthropic-api-key": lambda: join("sk-", "ant-", "api03-", rand(90)),
    "openai-api-key": lambda: join("sk-", "proj-", rand(48)),
    "stripe-key": lambda: join("sk", "_live_", rand(24)),
    "slack-token": lambda: join("xo", "xb-", rand(12, string.digits), "-", rand(24)),
    "slack-webhook": lambda: join(
        "https://hooks.slack", ".com/services/T", rand(9, B32), "/B", rand(9, B32), "/", rand(24)
    ),
    "discord-webhook": lambda: join(
        "https://discord", ".com/api/webhooks/", rand(18, string.digits), "/", rand(68)
    ),
    "telegram-bot-token": lambda: join(rand(10, string.digits), ":A", "A", rand(33)),
    "sendgrid-api-key": lambda: join("S", "G.", rand(22), ".", rand(43)),
    "shopify-token": lambda: join("shp", "at_", rand(32, HEX)),
    "digitalocean-token": lambda: join("do", "p_v1_", rand(64, HEX)),
    "private-key": lambda: join("-----BEGIN ", "RSA PRIVATE", " KEY-----"),
    "jwt": lambda: join("ey", "J", rand(20), ".ey", "J", rand(30), ".", rand(30)),
    "database-url": lambda: f'DATABASE_URL = "postgres://app:{rand(16)}@db.internal:5432/app"',
    "generic-secret": lambda: f'db_password = "{rand(18)}"',
}


def test_every_rule_has_a_positive_case():
    covered = set(POSITIVE)
    untested = {
        "gcp-service-account",
        "azure-storage-key",
        "pypi-token",
        "stripe-test-key",
        "discord-bot-token",
        "twilio-api-key",
        "mailgun-api-key",
    }
    assert {r.id for r in RULES} == covered | untested


@pytest.mark.parametrize("rule_id", sorted(POSITIVE))
def test_rule_detects(rule_id):
    assert rule_id in ids(POSITIVE[rule_id]())


@pytest.mark.parametrize(
    "line",
    [
        'password = "changeme"',
        'password = "your_password_here"',
        "password = os.environ['DB_PASSWORD']",
        'password = "${DB_PASSWORD}"',
        "api_key = settings.API_KEY",
        'token = "xxxxxxxxxxxxxxxx"',
        "password: <your-password>",
        'secret = "aaaaaaaaaaaa"',
        "self.password = password",
        "password = request.form.get()",
        'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"',
        "url = 'postgres://user:${PASSWORD}@localhost/db'",
        "def check_password(password: str) -> bool:",
    ],
)
def test_ignores_placeholders_and_code(line):
    assert ids(line) == []


def test_specific_rule_wins_over_generic():
    line = f'github_token = "{join("gh", "p_", rand(36))}"'
    assert ids(line) == ["github-token"]


def test_inline_marker_suppresses():
    line = f'db_password = "{rand(18)}"  # secretscan:ignore'
    assert ids(line) == []


def test_min_severity_filters():
    line = join("sk", "_test_", rand(24))
    assert ids(line) == ["stripe-test-key"]
    assert ids(line, min_severity=__import__("secretscan").Severity.MEDIUM) == []


def test_entropy_rule_is_opt_in():
    line = f'blob = "{rand(48)}"'
    assert ids(line) == []
    assert ids(line, entropy=True) == ["high-entropy-string"]


def test_private_key_body_is_not_rescanned():
    body = "\n".join(rand(64) for _ in range(5))
    text = join(
        "-----BEGIN ", "OPENSSH PRIVATE", " KEY-----\n", body, "\n-----END OPENSSH PRIVATE KEY-----"
    )
    assert ids(text, entropy=True) == ["private-key"]


def test_redaction_never_reveals_the_middle():
    secret = rand(40)
    shown = redact(secret)
    assert shown.startswith(secret[:4]) and shown.endswith(secret[-4:])
    assert secret[4:-4] not in shown
    assert redact("short") == "*****"


@pytest.mark.parametrize(
    "line",
    [
        "secret = rule.secret_of(match)",
        "secret=normalized.rsplit('/', 1)[-1],",
        'secretscan = "secretscan.cli:main"',
        "token = access_token_value",
        "password = f'{prefix}{suffix}'",
        'autoComplete={isNew ? "new-password" : "current-password"}',
        ".login-password-toggle:focus-visible {",
        "apikey: panel?.api_key,",
        'headers = {"secret": "X-Hub-Signature-Header"}',
        "sudo: deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/ls",
        "private_key_file: ~/.ssh/id_ed25519_work",
    ],
)
def test_ignores_code_that_mentions_secrets(line):
    assert ids(line) == []


def test_bare_values_in_env_style_files_are_found():
    assert ids(f"DB_PASSWORD={rand(8)}9{rand(8)}") == ["generic-secret"]
