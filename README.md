# secretscan

**Find leaked passwords, API keys and private keys in your code and git history before they reach GitHub.**

[![CI](https://github.com/ademmrewind/secretscan/actions/workflows/ci.yml/badge.svg)](https://github.com/ademmrewind/secretscan/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

`secretscan` is a fast, zero-dependency command-line scanner for hard-coded secrets. You can:

- check a project before you publish it;
- block commits that would add a secret, with a pre-commit hook;
- audit the **whole commit history**, where a secret you deleted is still recoverable.

```console
$ secretscan
HIGH   stripe-key  app/payments.js:1:35
       Stripe secret or restricted key
       const stripe = require("stripe")("sk_l************************FRIB");
       fingerprint:ad6f30ebef34a5b8

HIGH   database-url  app/settings.py:2:34
       Database connection string with a password
       DATABASE_URL = "postgres://admin:u8**********d6@10.0.0.5:5432/prod"
       fingerprint:acd7b6721a81bf03

HIGH   github-token  app/settings.py:3:17
       GitHub token
       GITHUB_TOKEN = "ghp_************************AjIh"
       fingerprint:437f0a081f8a4fc7

HIGH   sensitive-file  .env
       Environment file (.env)
       fingerprint:22544e88035598d7

✗ 4 potential secrets in 4 files (4 high).
```

The report never prints a full secret, so it is safe to paste into an issue or keep as a CI log.

---

## Features

- **29 detectors.** They cover AWS, Google Cloud, Azure, GitHub, GitLab, OpenAI, Anthropic, Stripe, Slack, Discord, Telegram, SendGrid, npm, PyPI and more, plus private keys, JWTs, database URLs with passwords, and generic `password = "..."` assignments. Run `secretscan rules` for the full list.
- **Sensitive file detection.** `.env`, `id_rsa`, `*.pem`, `*.p12`, KeePass databases, `.npmrc`, `.pypirc`, `credentials.json`, `terraform.tfstate` and similar files are reported whatever they contain.
- **Git-aware.**
  - `secretscan staged` checks only what you are about to commit.
  - `secretscan history` walks every commit on every branch.
- **Pre-commit hook.** Install it with one command, or use the [pre-commit](https://pre-commit.com) framework.
- **Low noise.** Each match is filtered before it is reported:
  - an entropy check;
  - a placeholder filter (`changeme`, `${VAR}`, `your_api_key`, `os.environ[...]`, `AKIA…EXAMPLE`);
  - code-shape filters, so `password = request.form.get(...)` or `autoComplete="new-password"` are not reported.
- **CI-ready output.** Reports come as colored text, JSON or SARIF 2.1.0. SARIF results appear in GitHub's **Security → Code scanning** tab.
- **Allow-listing.** Use an inline `# secretscan:ignore`, path globs, per-finding fingerprints or per-rule switches in `.secretscanignore`.
- **Zero dependencies.** It is pure Python standard library and runs on Linux, macOS and Windows with Python 3.9+.

## Installation

```bash
pip install git+https://github.com/ademmrewind/secretscan.git
```

Or, to run it without installing:

```bash
pipx run --spec git+https://github.com/ademmrewind/secretscan.git secretscan
```

## Usage

```bash
secretscan                          # scan the current directory
secretscan scan src/ config/        # scan specific paths
secretscan history                  # scan every commit in the repository
secretscan history --since origin/main   # only commits not pushed yet
secretscan staged                   # scan staged changes
secretscan rules                    # list all detection rules
```

### Common options

| Option | Description |
| --- | --- |
| `-f, --format text\|json\|sarif` | Report format (default `text`) |
| `-o, --output FILE` | Write the report to a file |
| `-s, --min-severity LEVEL` | Hide findings below `low`, `medium` or `high` |
| `--fail-on LEVEL` | Exit with `1` only for findings at or above `LEVEL` |
| `--entropy` | Also report long random-looking strings with no other context |
| `-e, --exclude GLOB` | Skip matching paths (repeatable) |
| `--disable-rule ID` | Turn a rule off (repeatable) |
| `--no-default-excludes` | Also scan `node_modules`, `.venv`, `dist`, lock files, … |
| `--max-file-size KB` | Skip large files (default 2048 KB) |

**Exit codes:**

| Code | Meaning |
| --- | --- |
| `0` | No findings |
| `1` | Secrets found |
| `2` | Error (for example, not a git repository) |

## Block secrets at commit time

### Option 1: built-in hook

```bash
cd your-repo
secretscan install-hook
```

From now on, a commit that adds a secret is stopped before it is created:

```console
$ git commit -m "add payment config"
HIGH   stripe-key  billing/config.py:4:12
       ...
Commit blocked by secretscan. Remove the secret, or allow-list it if it is a false positive.
```

### Option 2: the pre-commit framework

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/ademmrewind/secretscan
    rev: v0.1.0
    hooks:
      - id: secretscan
```

## Use in GitHub Actions

```yaml
- uses: actions/checkout@v5
  with:
    fetch-depth: 0              # full history for `secretscan history`
- uses: actions/setup-python@v6
  with:
    python-version: "3.12"
- run: pip install git+https://github.com/ademmrewind/secretscan.git
- run: secretscan history --format sarif --output secretscan.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: secretscan.sarif
```

## Handling false positives

You can allow-list a finding in three ways:

1. **On the line itself:**

   ```python
   EXAMPLE_KEY = "sk_test_for_docs_only"  # secretscan:ignore
   ```

   `pragma: allowlist secret` and `gitleaks:allow` are also recognised.

2. **In `.secretscanignore`** at the root of the scanned directory or repository:

   ```gitignore
   # Paths (gitignore-style globs)
   tests/fixtures/
   docs/**/*.md

   # One specific finding: copy the fingerprint from the report
   fingerprint:acd7b6721a81bf03

   # A whole rule
   rule:jwt
   ```

3. **On the command line:** `--exclude 'vendor/'` or `--disable-rule generic-secret`.

A fingerprint is derived from the rule, the file path and the secret, so it stays the same when lines move. It does not reveal the secret.

## How it works

1. **Walk.** Files are discovered with `os.walk`. Default excludes (`.git`, `node_modules`, `.venv`, `dist`, lock files, minified bundles), `.secretscanignore`, binary files and files over the size limit are skipped.
2. **Match.** Each line goes through a cheap keyword pre-filter, then the regular expressions of the matching rules. Specific rules run before generic ones, and a span already claimed by a specific rule is not reported again.
3. **Validate.** A candidate is dropped when it fails its rule's Shannon-entropy threshold, or when it looks like a placeholder or code rather than a literal.
4. **Git mode.** `git diff --cached` or `git log -p --all` is parsed with `-U0`, and only *added* lines are scanned, with their real line numbers. A secret that appears in many commits is reported once, at the newest commit that adds it.
5. **Report.** The secret is redacted and given a stable fingerprint, then written as text, JSON or SARIF.

## Development

```bash
git clone https://github.com/ademmrewind/secretscan.git
cd secretscan
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

pytest           # 67 tests
ruff check .
ruff format --check .
```

The test suite builds every fake credential at runtime from harmless pieces, so this repository never contains anything that looks like a real secret. CI also runs `secretscan` on its own history.

### Adding a rule

Rules live in [`src/secretscan/rules.py`](src/secretscan/rules.py). Each rule has:

- an id;
- a description;
- a regex, whose named group `secret` marks the part to report;
- a severity;
- optionally, `keywords` for the pre-filter and a `min_entropy`.

Add a positive case for the new rule to `POSITIVE` in [`tests/test_rules.py`](tests/test_rules.py).

## Limitations

- Pattern matching cannot prove a key is live. `secretscan` never calls third-party APIs to verify findings, by design.
- Secrets that are split across lines, encoded (base64 of base64) or built at runtime will not be found.
- A secret that was ever pushed must be treated as compromised: **rotate it**. Deleting it from history alone is not enough.

## License

[MIT](LICENSE) © Adem
