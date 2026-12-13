"""Detection rules.

Each rule is a regular expression. When it has a named group ``secret`` only
that part is reported (and redacted); otherwise the whole match is.

Rules with ``min_entropy`` also need the secret to look random, which keeps
keyword-based rules such as ``password = "..."`` from firing on ordinary words.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .entropy import PLAIN_NAME, looks_like_placeholder, shannon_entropy
from .models import Severity

H, M, L = Severity.HIGH, Severity.MEDIUM, Severity.LOW


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    pattern: re.Pattern
    severity: Severity
    min_entropy: float = 0.0
    keywords: tuple = ()
    check_placeholder: bool = False

    def _group(self, match: re.Match):
        for name in ("secret", "bare"):
            if name in self.pattern.groupindex and match.group(name) is not None:
                return name
        return 0

    def secret_of(self, match: re.Match) -> str:
        return match.group(self._group(match))

    def span_of(self, match: re.Match) -> tuple:
        return match.span(self._group(match))

    def accepts(self, match: re.Match) -> bool:
        secret = self.secret_of(match)
        if self.min_entropy and shannon_entropy(secret) < self.min_entropy:
            return False
        if self.check_placeholder and looks_like_placeholder(secret):
            return False
        # An unquoted value made only of letters and underscores is almost
        # always a variable name (``token = access_token``), not a secret.
        return not (self._group(match) == "bare" and PLAIN_NAME.match(secret))


def _rule(
    id: str,
    description: str,
    pattern: str,
    severity: Severity,
    *,
    min_entropy: float = 0.0,
    keywords: tuple = (),
    flags: int = 0,
    check_placeholder: bool = False,
) -> Rule:
    return Rule(
        id=id,
        description=description,
        pattern=re.compile(pattern, flags),
        severity=severity,
        min_entropy=min_entropy,
        keywords=tuple(k.lower() for k in keywords),
        check_placeholder=check_placeholder,
    )


# Quoted or bare value after ``key = `` / ``key: `` in code, YAML, .env and JSON.
_VALUE = (
    r"""\s*[:=]{1,2}>?\s*(?:["'`](?P<secret>[^"'`\s]{8,200})["'`]|(?P<bare>[^\s"'`,;#]{12,200}))"""
)

RULES: list = [
    # --- Cloud providers -------------------------------------------------
    _rule(
        "aws-access-key-id",
        "AWS access key ID",
        r"\b(?P<secret>(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b",
        H,
        keywords=("akia", "asia", "abia", "acca", "a3t"),
        check_placeholder=True,
    ),
    _rule(
        "aws-secret-access-key",
        "AWS secret access key",
        r"(?i)aws.{0,25}(?:secret|private).{0,25}?[:=]\s*[\"']?(?P<secret>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])",
        H,
        min_entropy=4.0,
        keywords=("aws",),
        check_placeholder=True,
    ),
    _rule(
        "google-api-key",
        "Google API key",
        r"\b(?P<secret>AIza[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])",
        H,
        keywords=("aiza",),
    ),
    _rule(
        "gcp-service-account",
        "Google Cloud service account key file",
        r"\"type\"\s*:\s*\"service_account\"",
        M,
        keywords=("service_account",),
    ),
    _rule(
        "azure-storage-key",
        "Azure storage account key",
        r"AccountKey=(?P<secret>[A-Za-z0-9+/]{86}==)",
        H,
        keywords=("accountkey",),
    ),
    _rule(
        "digitalocean-token",
        "DigitalOcean personal access token",
        r"\b(?P<secret>do[por]_v1_[a-f0-9]{64})\b",
        H,
        keywords=("_v1_",),
    ),
    # --- Code hosting & package registries ---------------------------------
    _rule(
        "github-token",
        "GitHub token",
        r"\b(?P<secret>gh[pousr]_[A-Za-z0-9]{36,255})\b",
        H,
        keywords=("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
    ),
    _rule(
        "github-fine-grained-token",
        "GitHub fine-grained personal access token",
        r"\b(?P<secret>github_pat_[A-Za-z0-9_]{82})\b",
        H,
        keywords=("github_pat_",),
    ),
    _rule(
        "gitlab-token",
        "GitLab personal access token",
        r"\b(?P<secret>glpat-[A-Za-z0-9_\-]{20,})",
        H,
        keywords=("glpat-",),
    ),
    _rule(
        "npm-token",
        "npm access token",
        r"\b(?P<secret>npm_[A-Za-z0-9]{36})\b",
        H,
        keywords=("npm_",),
    ),
    _rule(
        "pypi-token",
        "PyPI upload token",
        r"\b(?P<secret>pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})",
        H,
        keywords=("pypi-ageichlwas5vcmc",),
    ),
    _rule(
        "huggingface-token",
        "Hugging Face access token",
        r"\b(?P<secret>hf_[A-Za-z]{34})\b",
        H,
        keywords=("hf_",),
    ),
    # --- AI providers ------------------------------------------------------
    _rule(
        "anthropic-api-key",
        "Anthropic API key",
        r"\b(?P<secret>sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,})",
        H,
        keywords=("sk-ant-",),
    ),
    _rule(
        "openai-api-key",
        "OpenAI API key",
        r"\b(?P<secret>sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})",
        H,
        keywords=("sk-proj-", "sk-svcacct-", "sk-admin-", "t3blbkfj"),
    ),
    # --- Payments & messaging ----------------------------------------------
    _rule(
        "stripe-key",
        "Stripe secret or restricted key",
        r"\b(?P<secret>(?:sk|rk)_live_[A-Za-z0-9]{20,})\b",
        H,
        keywords=("sk_live_", "rk_live_"),
    ),
    _rule(
        "stripe-test-key",
        "Stripe test-mode secret key",
        r"\b(?P<secret>(?:sk|rk)_test_[A-Za-z0-9]{20,})\b",
        L,
        keywords=("sk_test_", "rk_test_"),
    ),
    _rule(
        "slack-token",
        "Slack token",
        r"\b(?P<secret>xox[baprs]-[A-Za-z0-9\-]{10,})",
        H,
        keywords=("xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"),
    ),
    _rule(
        "slack-webhook",
        "Slack incoming webhook URL",
        r"(?P<secret>https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})",
        M,
        keywords=("hooks.slack.com",),
    ),
    _rule(
        "discord-webhook",
        "Discord webhook URL",
        r"(?P<secret>https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{60,})",
        M,
        keywords=("discord",),
    ),
    _rule(
        "discord-bot-token",
        "Discord bot token",
        r"\b(?P<secret>[MNO][A-Za-z0-9_\-]{23,25}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38})\b",
        H,
        min_entropy=4.0,
    ),
    _rule(
        "telegram-bot-token",
        "Telegram bot token",
        r"\b(?P<secret>\d{8,10}:AA[A-Za-z0-9_\-]{33})(?![A-Za-z0-9_\-])",
        H,
        keywords=(":aa",),
    ),
    _rule(
        "twilio-api-key",
        "Twilio API key",
        r"\b(?P<secret>SK[0-9a-fA-F]{32})\b",
        M,
        min_entropy=3.0,
        keywords=("sk",),
    ),
    _rule(
        "sendgrid-api-key",
        "SendGrid API key",
        r"\b(?P<secret>SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})(?![A-Za-z0-9_\-])",
        H,
        keywords=("sg.",),
    ),
    _rule(
        "mailgun-api-key",
        "Mailgun API key",
        r"\b(?P<secret>key-[0-9a-f]{32})\b",
        M,
        keywords=("key-",),
    ),
    _rule(
        "shopify-token",
        "Shopify access token",
        r"\b(?P<secret>shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b",
        H,
        keywords=("shpat_", "shpca_", "shppa_", "shpss_"),
    ),
    # --- Keys, tokens & connection strings ---------------------------------
    _rule(
        "private-key",
        "Private key",
        r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----",
        H,
        keywords=("private key",),
    ),
    _rule(
        "jwt",
        "JSON Web Token",
        r"\b(?P<secret>eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})",
        M,
        keywords=("eyj",),
    ),
    _rule(
        "database-url",
        "Database connection string with a password",
        r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql)://"
        r"[^:@\s/\"']+:(?P<secret>[^@\s/\"']{4,})@",
        H,
        keywords=("://",),
        check_placeholder=True,
    ),
    _rule(
        "generic-secret",
        "Hard-coded password or secret",
        r"(?i)\b[\w.\-]*(?:password|passwd|pwd|secret|api[_\-]?key|apikey|access[_\-]?key|"
        r"auth[_\-]?token|access[_\-]?token|client[_\-]?secret|private[_\-]?key|token)[\w.\-]*[\"']?"
        + _VALUE,
        M,
        min_entropy=3.0,
        keywords=("pass", "pwd", "secret", "key", "token"),
        check_placeholder=True,
    ),
]

# Only reported with --entropy: long random-looking quoted strings with no
# other context. Useful for audits, noisy for everyday use.
ENTROPY_RULE = _rule(
    "high-entropy-string",
    "High-entropy string",
    r"[\"'`](?P<secret>[A-Za-z0-9+/=_\-]{32,200})[\"'`]",
    L,
    min_entropy=4.5,
    check_placeholder=True,
)

_BY_ID = {rule.id: rule for rule in [*RULES, ENTROPY_RULE]}


def get_rule(rule_id: str) -> Rule | None:
    return _BY_ID.get(rule_id)


# File names that are secrets by themselves, whatever they contain.
SENSITIVE_FILES: list = [
    (
        re.compile(r"(?:^|/)\.env(?:\.(?!example$|sample$|template$|dist$|defaults?$)[\w.\-]+)?$"),
        "Environment file (.env)",
        H,
    ),
    (re.compile(r"(?:^|/)id_(?:rsa|dsa|ecdsa|ed25519)$"), "SSH private key file", H),
    (
        re.compile(r"\.(?:pem|key|p12|pfx|jks|keystore|ppk|asc)$", re.I),
        "Key or certificate store",
        M,
    ),
    (re.compile(r"\.(?:kdbx?|psafe3|agilekeychain)$", re.I), "Password manager database", H),
    (
        re.compile(r"(?:^|/)\.(?:npmrc|pypirc|netrc|git-credentials|htpasswd)$"),
        "Credentials configuration file",
        M,
    ),
    (
        re.compile(r"(?:^|/)(?:credentials|secrets?)\.(?:json|ya?ml|toml|ini|xml)$", re.I),
        "Credentials file",
        M,
    ),
    (
        re.compile(r"(?:^|/)terraform\.tfstate(?:\.backup)?$"),
        "Terraform state (may hold secrets)",
        M,
    ),
]
