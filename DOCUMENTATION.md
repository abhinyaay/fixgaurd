# FixGuard Documentation

> **Safe Code Evolution. Zero Guesswork.**

FixGuard is a verifiable, local-first CLI tool for safe code evolution. It analyzes, fixes, and hardens your codebase with complete rollback safety.

---

## Table of Contents

1. [Core Principles](#core-principles)
2. [Requirements](#requirements)
3. [Installation](#installation)
4. [Commands](#commands)
5. [Features](#features)
6. [AI Provider Setup](#ai-provider-setup)
7. [Configuration](#configuration)
8. [CI/CD Integration](#cicd-integration)
9. [Troubleshooting](#troubleshooting)

---

## Core Principles

| Principle | Description |
|-----------|-------------|
| **AI has zero authority** | Tools and tests are the judges, not AI |
| **Every change is verifiable** | Backed by real linters, scanners, tests |
| **Every change is reversible** | Per-file backups and exact rollback |
| **Every action is logged** | Immutable, timestamped run logs |
| **If uncertain → report** | Never guess, always report |

---

## Requirements

### System Requirements

| Requirement | Version | Notes |
|-------------|---------|-------|
| Node.js | 18+ | Required for CLI |
| npm | 9+ | Package manager |
| Python | 3.8+ | Required: runs the analysis layer (no packages needed) |
| Git | 2.0+ | Optional: records the commit each run started from |

### Optional Dependencies

| Tool | Purpose | Auto-detected |
|------|---------|---------------|
| ESLint | JavaScript/TypeScript analysis | ✅ |
| Ruff | Python analysis | ✅ |
| Bandit | Python security scanning | ✅ |
| Jest/Vitest/Mocha | JavaScript testing | ✅ |
| pytest | Python testing | ✅ |

---

## Installation

### From npm (Recommended)

```bash
npm install -g fixguard
```

### From Source

```bash
# Clone the repository
git clone https://github.com/abhinyaay/fixgaurd.git
cd fixgaurd

# Install dependencies
npm install

# Build
npm run build

# Link globally
npm link

# Verify installation
fixguard --version
```

### Verify Installation

```bash
fixguard doctor .
```

`doctor` checks Node.js, the Python analysis layer, git, ESLint, Ruff, Bandit, `npm audit`, Ollama and AI API keys, and prints an install hint for anything missing.

---

## Commands

| Command | Description |
|---------|-------------|
| `scan <path>` | Analyze and optionally fix code issues |
| `report [path]` | Generate a report from the latest (or a given) run |
| `rollback <run-id>` | Restore every file a run changed (`latest` works) |
| `apply [run-id]` | Apply proposals from a guided-refactor scan |
| `heal <path>` | AI-powered test-fix loop |
| `history [path]` | List previous runs |
| `doctor [path]` | Check installed tools |
| `init [path]` | Create a configuration file |
| `rules` | List fixable rules |
| `baseline [path]` | Record current findings so only new ones are reported |
| `hook install\|uninstall` | Git pre-commit hook that scans staged files |

### `fixguard scan`

```bash
fixguard scan .                          # read-only analysis (default)
fixguard scan . --auto-fix               # apply low-risk fixes, then verify
fixguard scan . --mode=guided-refactor   # review every proposed change
fixguard scan . --ci                     # strict, exits 1 on findings >= failOn
fixguard scan . --format html --output report.html
fixguard scan . --ci --format sarif > fixguard.sarif
```

**Options:**

| Flag | Description | Default |
|------|-------------|---------|
| `--auto-fix` | Same as `--mode safe-fix` | off |
| `--mode <mode>` | observe, safe-fix, guided-refactor, ci | observe |
| `--ci` | CI mode: strict, non-interactive | off |
| `--config <path>` | Configuration file | auto-detected |
| `--format <fmt>` | Also write a report: markdown, html, json, sarif, summary | - |
| `--output <file>` | Report destination | stdout |
| `--fail-on <sev>` | Exit 1 when a finding reaches info/warning/error/critical (`none` to disable) | `error` in ci, otherwise `none` |
| `-y, --yes` | guided-refactor: apply every approved proposal without asking | off |
| `--no-tests` | Do not run the test suite during verification | tests run |
| `--changed [ref]` | Only report files changed since `ref` (no ref: uncommitted and untracked files; a branch: changes since its merge-base) | all files |
| `--staged` | Only report files staged for commit | off |
| `--baseline <file>` | Hide findings recorded in this baseline | `.fixguard-baseline.json` if present |
| `--no-baseline` | Show every finding, ignoring the baseline | off |
| `--python <path>` | Python interpreter | `python3` |
| `-v, --verbose` | Show every finding plus recommendations | first 40 |
| `-q, --quiet` | One-line summary only | off |

**Execution Modes:**

| Mode | Description | Changes files | Interactive |
|------|-------------|---------------|-------------|
| `observe` | Read-only analysis | ❌ | – |
| `safe-fix` | Fixes with confidence ≥ 0.9 on info/warning findings | ✅ | ❌ |
| `guided-refactor` | Fixes with confidence ≥ 0.6, any severity, after approval | ✅ on approval | ✅ |
| `ci` | Read-only, fails on findings ≥ `failOn` | ❌ | ❌ |

In guided-refactor mode FixGuard shows a coloured diff for each proposal and asks `[y]es / [N]o / [a]ll / [q]uit`. When it is not attached to a terminal it saves the proposals instead, and `fixguard apply <run-id>` applies them later.

**How a fixing scan works:**

```
1. Snapshot (record git commit; per-file backups happen on first write)
2. Detect languages, frameworks, test framework
3. Static analysis, security scan, secret detection, hardening review
4. Drop ignored paths, disabled rules and inline-suppressed findings
5. Generate fixes bottom-up per file; the decision engine checks mode,
   confidence, severity and sensitive code (auth, payments, deletes)
6. Run the test suite once (baseline) before the first change
7. Apply fixes (or ask / propose)
8. Verify: re-analyse and re-run tests
9. Any new error/critical finding or more failing tests -> roll back everything
```

---

### `fixguard heal`

```bash
fixguard heal .                               # Ollama, local and free (default)
fixguard heal . --ai-provider=groq            # free tier, GROQ_API_KEY
fixguard heal . --ai-provider=openai          # OPENAI_API_KEY
fixguard heal . --ai-provider=anthropic       # ANTHROPIC_API_KEY
fixguard heal . --max-iterations=3 --dry-run  # preview only
```

**Options:**

| Flag | Description | Default |
|------|-------------|---------|
| `--max-iterations <n>` | Maximum fix attempts | 5 |
| `--ai-provider <name>` | ollama, openai, anthropic, groq | ollama (or config) |
| `--model <model>` | Model name | ollama: `codellama`, openai: `gpt-4o-mini`, anthropic: `claude-sonnet-5-6`, groq: `llama-3.3-70b-versatile` |
| `--base-url <url>` | Ollama host or OpenAI-compatible endpoint | - |
| `--dry-run` | Preview without applying | off |
| `--keep-changes` | Keep AI changes even if more tests fail | off |

**How It Works:**

```
1. Detect the test framework (fails fast if there is none)
2. Create safety snapshot
3. Run tests
4. Group failures by test file and find the source file each one tests
5. Send the failing tests, test code and source file to the model
6. Accept the reply only if it is a complete file, then write it (backed up)
7. Repeat until tests pass, nothing changes, or max iterations
8. If more tests fail than at the start, roll back every AI change
```

---

### `fixguard report`

```bash
fixguard report .                       # Markdown for the latest run
fixguard report . --format=html         # self-contained HTML page
fixguard report . --format=sarif        # SARIF 2.1.0
fixguard report . --run-id=1a2b3c4d --output=./reports/scan.json --format=json
```

| Flag | Description | Default |
|------|-------------|---------|
| `--format <fmt>` | markdown, html, json, sarif | markdown |
| `--output <path>` | Output file path | `.fixguard/reports/<run-id>.<ext>` |
| `--run-id <id>` | Run ID or unique prefix | latest |

---

### `fixguard rollback`

```bash
fixguard rollback latest              # most recent run that changed files
fixguard rollback 1a2b3c4d            # run ID or unique prefix
fixguard rollback 1a2b3c4d --dry-run  # list files that would be restored
fixguard rollback latest --path ./service   # run made in another directory
fixguard rollback latest --force      # also restore files edited after the run
```

Rollback restores only the files the run changed (and deletes files it created). Your other uncommitted work is never touched. If you edited a file after the run, rollback stops and names it unless you pass `--force`.

### `fixguard baseline`

```bash
fixguard baseline .                          # writes .fixguard-baseline.json
fixguard baseline . --output ci/baseline.json
fixguard scan . --ci                         # now fails only on new findings
fixguard scan . --no-baseline                # see everything again
```

A baseline records each finding by file, rule and the text of the offending line (not the line number), so known issues stay hidden when code moves around, and a new copy of the same problem still shows up. Secrets themselves are never written to the file. Baselines apply in `observe` and `ci` mode; fixing modes always see every finding. Commit the file and re-run `fixguard baseline` after cleaning issues up.

### `fixguard hook`

```bash
fixguard hook install                    # blocks commits with staged error/critical findings
fixguard hook install --fail-on warning  # stricter
fixguard hook install --force            # replace an existing pre-commit hook (kept as pre-commit.fixguard-backup)
fixguard hook uninstall                  # removes it and restores the previous hook
git commit --no-verify                   # skip the check once
```

The hook runs `fixguard scan <path> --changed --staged --ci -q` (falling back to `npx --no-install fixguard`), so only the files in the commit are checked and the baseline is honoured. Honours `core.hooksPath`.

### `fixguard apply`, `history`, `doctor`, `init`, `rules`

```bash
fixguard apply                 # review proposals from the latest guided-refactor scan
fixguard apply 1a2b --yes      # apply all of them
fixguard history               # runs, findings, files changed, status
fixguard init                  # create .fixguardrc.json, add .fixguard/ to .gitignore
fixguard rules                 # what can be fixed and in which mode
```

---

## Features

### Multi-Language Support

| Language | Static Analysis | Security Scan | Fix Templates |
|----------|-----------------|---------------|---------------|
| TypeScript / JavaScript | ESLint, or built-in rules (incl. unused variables, missing semicolons) | `npm audit`, built-in rules, secrets, hardening | ✅ |
| Python | Ruff, or built-in rules (incl. unused imports); mutable default arguments always | Bandit or built-in rules, `pip-audit` on pinned `requirements*.txt`, secrets, hardening | ✅ |
| Go | `go vet` (when Go is installed; never downloads modules) | Built-in rules: SQL built from strings, `InsecureSkipVerify`, `sh -c`, weak hashes, servers without timeouts | – |
| Shell (`.sh`, `.bash`) | ShellCheck, or built-in rules (`rm -rf "$VAR"`, unquoted tests, no `set -e`) | `curl \| sh`, `eval`, `chmod 777`, `curl -k` | – |
| Dockerfile / docker-compose | – | Unpinned images, root, `curl \| sh`, secrets in `ENV`/`ARG`, `ADD` from URLs, privileged, Docker socket | – |
| Kubernetes manifests | – | Privileged, privilege escalation, root, host network/PID/IPC, `hostPath`, added capabilities, unpinned images, no resource limits | – |
| Terraform (`.tf`) | – | Public buckets, public access block off, public databases, ingress from `0.0.0.0/0` (error for SSH/RDP/database ports), unencrypted storage, logging off | – |
| Java, Ruby, PHP, C#, Rust, Kotlin, GitHub Actions, ... | Semgrep (when installed) | Semgrep (when installed), secret detection | – |
| Config files | – | Secret detection | – |

**Dependencies:** with [OSV-Scanner](https://google.github.io/osv-scanner/) installed, every lockfile and manifest it understands (npm, Yarn, pnpm, PyPI, Poetry, Go, Cargo, Maven, Gradle, RubyGems, Composer, NuGet, ...) is checked against the OSV database, including indirect dependencies it resolves itself. One finding per vulnerable package names its CVEs and the lowest version that fixes all of them. OSV-Scanner then replaces `npm audit` and `pip-audit`; without it, those two are used.

Built-in security rules include: `eval`/`new Function`, command injection, reflected XSS (`res.send(... req.query ...)`), `innerHTML`, SQL built from strings, pickle, `yaml.load`, `shell=True`, disabled TLS verification, weak hashes, Flask `debug=True`, binding to `0.0.0.0`, and `.env` files with secrets that git does not ignore.

### Security Hardening (OWASP-Compliant)

- ✅ Hardcoded secret detection (API keys, passwords)
- ✅ SQL injection prevention
- ✅ XSS vulnerability detection
- ✅ Rate limiting checks
- ✅ Input validation checks

### Supported Fixes

**JavaScript/TypeScript:**
- `no-unused-vars` - Remove unused variables
- `semi` - Add missing semicolons
- `eqeqeq` - Use strict equality (`===`)
- `prefer-const` - Use const instead of let
- `no-var` - Use let/const instead of var
- `no-console` - Remove console statements
- `no-trailing-spaces` - Remove trailing whitespace

**Python:**
- `F401` - Remove unused imports
- `F841` - Remove unused variables
- `E711` - Use `is None` instead of `== None`
- `W291` - Remove trailing whitespace
- `W292` - Add newline at end of file

**Security (proposed in guided-refactor mode, never auto-applied):**
- `secret-detection` - Move secrets to environment variables (Python: only when `os` is already imported)
- `B506` - `yaml.load` → `yaml.safe_load`
- `B501` / `tls-verification-disabled` - Re-enable TLS certificate verification
- `B201` - Read Flask debug mode from `FLASK_DEBUG` instead of hardcoding `debug=True`
- `B006` - `def f(items=[])` → `items=None` plus `if items is None: items = []` (simple `[]`, `{}`, `set()` defaults on unannotated parameters)

---

## AI Provider Setup

### Option 1: Ollama (Local, Free) - RECOMMENDED

```bash
# Step 1: Install Ollama
curl -fsSL https://ollama.com/install.sh | sh

# Step 2: Start the Ollama server
ollama serve

# Step 3: Pull a model (one-time, ~4GB download)
ollama pull codellama

# Step 4: Use FixGuard
fixguard heal .
```

**Pros:** Free, private, no API key needed  
**Cons:** Requires ~4GB disk space, local compute

---

### Option 2: Groq (Cloud, Free Tier) - FAST!

```bash
# Step 1: Get FREE API key from https://console.groq.com

# Step 2: Set environment variable
export GROQ_API_KEY=gsk-your-key-here

# Step 3: Use FixGuard with Groq
fixguard heal . --ai-provider=groq
```

**Pros:** Free tier, very fast inference  
**Cons:** Requires internet, API key

---

### Option 3: OpenAI (Cloud, Paid)

```bash
# Step 1: Get API key from https://platform.openai.com

# Step 2: Set environment variable
export OPENAI_API_KEY=sk-your-key-here

# Step 3: Use FixGuard with OpenAI
fixguard heal . --ai-provider=openai --model=gpt-4
```

**Pros:** High quality, GPT-4  
**Cons:** Paid, requires API key

---

### Option 4: Anthropic Claude (Cloud, Paid)

```bash
# Step 1: Get API key from https://console.anthropic.com

# Step 2: Set environment variable
export ANTHROPIC_API_KEY=sk-ant-your-key-here

# Step 3: Use FixGuard with Anthropic
fixguard heal . --ai-provider=anthropic
```

---

## Configuration

### Configuration File

FixGuard reads the first of `.fixguardrc.json`, `.fixguardrc`, `fixguard.config.json`, `.fixguardrc.yml`, `.fixguardrc.yaml` in the scanned directory, or the file given with `--config`. `fixguard init` creates one.

```json
{
  "ignore": ["**/*.test.*", "fixtures/**", "legacy/**"],
  "disabledRules": ["no-console", "missing-rate-limiting"],
  "failOn": "error",
  "runTests": true,
  "python": "python3",
  "semgrep": { "enabled": "auto", "config": ["p/default"], "minConfidence": "medium" },
  "osvScanner": { "enabled": "auto" },
  "ai": { "provider": "ollama", "model": "codellama", "baseUrl": "http://localhost:11434" }
}
```

| Field | Description | Default |
|-------|-------------|---------|
| `ignore` | Glob patterns relative to the scanned directory (`**`, `*`, `?`) | `[]` |
| `disabledRules` | Rule IDs to drop from results | `[]` |
| `failOn` | Severity that makes `--ci` exit 1 (`info`, `warning`, `error`, `critical`, `none`) | `error` |
| `runTests` | Run the test suite to verify fixes | `true` |
| `python` | Python interpreter for the analysis layer | `python3` |
| `semgrep.enabled` | `"auto"` (run when installed), `true` (also warn when missing), `false` | `"auto"` |
| `semgrep.config` | Rule sets: registry names (`p/python`, `p/owasp-top-ten`), files or folders | the project's `.semgrep.yml` / `.semgrep/`, else `p/default` |
| `semgrep.minConfidence` | Hide rules Semgrep labels below this confidence (`low`, `medium`, `high`); unlabelled rules are always kept | `medium` |
| `osvScanner.enabled` | `"auto"`, `true`, `false` | `"auto"` |
| `ai` | Defaults for `heal` | Ollama |

`node_modules`, `.git`, `dist`, `build`, virtualenvs, caches and `.fixguard` are always skipped.

### Semgrep and OSV-Scanner

Install either one and FixGuard uses it automatically:

```bash
pip install semgrep            # or: brew install semgrep
brew install osv-scanner       # or a release binary from github.com/google/osv-scanner
fixguard doctor                # shows whether they were found
```

- Semgrep runs once over the whole project with `--metrics=off`. Registry rule sets such as `p/default` are downloaded from semgrep.dev on each run; for offline use, point `semgrep.config` at local rule files. A Semgrep finding on the same line and CWE as a FixGuard, Bandit or ESLint finding is dropped as a duplicate. `p/default` includes many low-confidence "audit" rules (for example, every `path.join` on a function argument); `minConfidence: "medium"` hides them, `"low"` shows them.
- OSV-Scanner queries the OSV database (osv.dev) with the names and versions of your dependencies.
- If either tool fails (no network, unknown rule set), the scan continues and shows the reason as a warning.
- Rule ids: Semgrep findings keep Semgrep's id (`java.lang.security.audit.formatted-sql-string`); OSV findings are `osv-<package>`. Both work in `disabledRules` and `fixguard-ignore` comments.

### Custom Rules

```json
{
  "customRules": [
    {
      "id": "no-prod-url",
      "pattern": "api\\.mycompany\\.com",
      "message": "Use the API_URL setting instead of the production URL",
      "severity": "error",
      "files": ["src/**", "config/*.json"],
      "flags": "i"
    },
    {
      "id": "no-token-in-localstorage",
      "pattern": "localStorage\\.setItem\\(['\"]token",
      "message": "Tokens in localStorage can be read by any script on the page",
      "severity": "warning",
      "category": "security",
      "cwe": "CWE-922",
      "recommendation": "Use an httpOnly cookie"
    }
  ]
}
```

| Field | Required | Notes |
|-------|----------|-------|
| `id` | ✅ | Shown in findings; works in `disabledRules` and `fixguard-ignore: <id>` |
| `pattern` | ✅ | JavaScript regular expression, tested against each line |
| `message` | ✅ | |
| `severity` | | `info`, `warning` (default), `error`, `critical` |
| `files` | | Globs relative to the scanned directory (default: every text file) |
| `flags` | | `i` (ignore case) and/or `u` |
| `category` | | `custom` (default) or `security` |
| `recommendation`, `cwe`, `owasp` | | Shown in reports and SARIF |

An invalid pattern stops the scan with an error naming the rule. `fixguard rules` lists your custom rules.

### Inline Suppression

```js
const legacy = a == b;  // fixguard-ignore
const x = 1;            // fixguard-ignore: eqeqeq, no-var
// fixguard-ignore-next-line
eval(trustedCode);
```

Works with `#` comments in Python too.

### Environment Variables

| Variable | Description |
|----------|-------------|
| `OPENAI_API_KEY` | OpenAI API key |
| `ANTHROPIC_API_KEY` | Anthropic API key |
| `GROQ_API_KEY` | Groq API key |
| `OLLAMA_HOST` | Ollama address (default `http://localhost:11434`) |
| `FIXGUARD_PYTHON` | Python interpreter (overridden by `--python` / config) |
| `FIXGUARD_DEBUG` | Print debug logging |

### Project Structure

After running FixGuard, your project will have (add `.fixguard/` to `.gitignore`; `fixguard init` does it):

```
your-project/
├── .fixguard/
│   ├── runs/           # Full results of each scan (used by report/history/apply)
│   ├── logs/           # Timestamped action log per run
│   ├── snapshots/      # Run metadata + original copies of modified files
│   └── reports/        # Generated reports
```

---

## CI/CD Integration

### GitHub Action

```yaml
name: FixGuard
on: [pull_request]
permissions:
  contents: read
  pull-requests: write       # summary comment
  security-events: write     # only with upload-sarif
jobs:
  fixguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: abhinyaay/fixgaurd@main   # pin to a release tag once one is published
        id: fixguard
        with:
          path: .
          fail-on: error
          changed: auto            # PRs: files the PR changes; "false" = everything; or a ref
          comment: 'true'
          upload-sarif: 'true'
```

| Input | Default | |
|-------|---------|--|
| `path` | `.` | Directory to scan |
| `fail-on` | `error` | Fail at this severity (`none` never fails) |
| `changed` | `auto` | `auto`: on pull requests only the changed files (the history is fetched as needed); `false`: everything; or a git ref |
| `comment` | `true` | Post one summary comment and update it on later pushes. It is only created when there are findings, and turns green when they are fixed |
| `sarif-file` | `fixguard.sarif` | |
| `upload-sarif` | `false` | Upload to GitHub code scanning |
| `token` | `github.token` | Used for the comment |

Outputs: `exit-code` (0, 1, 2), `findings`, `sarif-file`. The summary also goes to the job's summary page. Comments on pull requests from forks are skipped with a warning when the token cannot write.

### GitHub Actions without the action (with code scanning)

```yaml
name: FixGuard Scan

on: [push, pull_request]

jobs:
  fixguard:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - run: npm install -g fixguard
      - run: fixguard scan . --ci --format sarif --output fixguard.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: fixguard.sarif
```

To fail pull requests only on files they change, check out full history and pass the base branch:

```yaml
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - run: fixguard scan . --ci --changed origin/${{ github.base_ref }}
```

### GitLab CI

```yaml
fixguard:
  image: nikolaik/python-nodejs:python3.12-nodejs20
  script:
    - npm install -g fixguard
    - fixguard scan . --ci --format markdown --output fixguard-report.md
  artifacts:
    when: always
    paths:
      - fixguard-report.md
```

### Pull request comments in other CI systems

`--format summary` writes a short markdown summary (counts, scope and the most severe findings with `file:line`) meant for merge request notes or job summaries:

```bash
fixguard scan . --ci --changed origin/main --format summary --output fixguard-summary.md
```

### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success (no findings at or above the threshold) |
| 1 | Findings at or above `failOn` / `--fail-on`, or fixes failed verification and were rolled back |
| 2 | FixGuard could not run (bad path, missing Python, invalid config) |

---

## Troubleshooting

### "Python analysis layer unavailable"

Install Python 3.8+ or point FixGuard at it: `--python /path/to/python3`, `FIXGUARD_PYTHON`, or `"python"` in the config. `fixguard doctor` shows what it found.

### "AI provider not available"

```bash
ollama serve && ollama pull codellama   # Ollama: server running and model pulled
export GROQ_API_KEY=gsk_...             # or a cloud provider key
```

### "Snapshot not found for run ID"

Run rollback from the directory you scanned, or pass `--path <dir>`. `fixguard history` lists run IDs.

### "These files were changed after the run"

You edited a file after FixGuard changed it. Rollback stops so your edits are not lost; use `--force` to restore anyway.

### "Verification passed (tests skipped: No test suite detected)"

Add tests (Jest, Vitest, Mocha, pytest, go test, or an `npm test` script) so fixes are checked against them.

### Fewer findings than expected

ESLint/Ruff/Bandit give deeper results than the built-in rules:

```bash
npm install --save-dev eslint && npx eslint --init
pip install ruff bandit
```

---

## Links

- **GitHub:** https://github.com/abhinyaay/fixgaurd
- **npm:** https://npmjs.com/package/fixguard
- **Feedback:** https://fixgaurd.online/feedback
- **Issues:** https://github.com/abhinyaay/fixgaurd/issues

---

## License

MIT License

---

*Made with 🖤 for developers who value safe, verifiable code evolution.*
