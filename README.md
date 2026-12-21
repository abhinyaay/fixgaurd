# FixGuard

A verifiable, local-first CLI for safe code evolution: find issues, fix the low-risk ones, verify every change with real tools and tests, and undo anything with one command.

[![CI](https://github.com/abhinyaay/fixgaurd/actions/workflows/ci.yml/badge.svg)](https://github.com/abhinyaay/fixgaurd/actions/workflows/ci.yml)

## Features

- 🔍 **Works out of the box** – JavaScript, TypeScript, Python, Go and shell scripts. Uses ESLint, Ruff, Bandit, `npm audit`, `pip-audit`, `go vet` and ShellCheck when installed, and falls back to built-in rules when they are not, so a scan is never silently empty.
- 🔑 **Secret detection** – AWS, GitHub, OpenAI, Anthropic, Groq, Slack, Stripe and Google keys, private keys and hardcoded passwords. Secrets are never printed.
- 🛡️ **Security hardening review** – SQL injection, XSS (stored and reflected), command injection, unsafe deserialization, disabled TLS checks, Flask debug mode, missing input validation and rate limiting, mapped to CWE and OWASP Top 10 (2021).
- 🐳 **Infrastructure checks** – Dockerfiles and docker-compose (unpinned images, root, `curl | sh`, secrets in `ENV`), Kubernetes manifests (privileged, host namespaces, `hostPath`, root, no resource limits) and Terraform (public buckets and databases, SSH/RDP open to the internet, unencrypted storage).
- 📐 **Your own rules** – add project-specific regex checks in the config file, no code needed.
- 🌐 **More languages with Semgrep** – when [Semgrep](https://semgrep.dev) is installed, its free rules cover Java, Ruby, PHP, C#, Rust, Kotlin, GitHub Actions and more (metrics always off). Duplicates of FixGuard's own findings are dropped, and low-confidence rules are hidden by default.
- 📦 **Dependencies of every ecosystem with OSV-Scanner** – when [OSV-Scanner](https://google.github.io/osv-scanner/) is installed, every lockfile (npm, PyPI, Go, Cargo, Maven, Gradle, RubyGems, Composer, NuGet, ...) is checked against the OSV database, including indirect dependencies, with the version that fixes them. It replaces `npm audit` and `pip-audit`.
- 🔧 **Safe auto-fix** – only high-confidence, behaviour-preserving fixes are applied automatically; everything else is proposed for review.
- ✅ **Verified changes** – after fixing, FixGuard re-runs the analysis and every test suite in the project (Jest, Vitest, Mocha, pytest, `node --test`, `go test`, `npm test`), each compared with its own baseline. If anything got worse, every change is rolled back automatically.
- 📌 **Baselines** – adopt FixGuard on an existing codebase: `fixguard baseline` records today's findings so scans and CI only report new ones.
- 🎯 **Changed files only** – `scan --changed` (uncommitted work), `--changed main` (this branch) or `--staged`, and a one-command git pre-commit hook.
- 🤖 **GitHub Action** – one step that scans pull requests, comments with a summary (and keeps that comment up to date) and fails only on new problems.
- ⏪ **Exact rollback** – each modified file is backed up before it is touched. `fixguard rollback latest` restores them without touching any of your other uncommitted work.
- 📊 **Reports** – Markdown, self-contained HTML, JSON and SARIF 2.1.0 (GitHub code scanning).
- 🔮 **AI heal loop (optional)** – runs your tests and asks a local (Ollama) or cloud model to fix the code under a failing test, keeping a change only if tests improve.

## Requirements

- Node.js 18+
- Python 3.8+ (the analysis layer; no Python packages required)
- Optional: ESLint, Ruff, Bandit, pip-audit, Go, ShellCheck, Semgrep, OSV-Scanner for deeper analysis; Ollama for `heal`

Run `fixguard doctor` to see what is available.

## Installation

```bash
npm install -g fixguard
```

From source:

```bash
git clone https://github.com/abhinyaay/fixgaurd.git
cd fixgaurd
npm install
npm run build
npm link
```

## Quick start

```bash
fixguard doctor .                 # check tools
fixguard scan .                   # read-only analysis
fixguard scan . --auto-fix        # apply low-risk fixes, verify, keep or roll back
fixguard scan . --mode guided-refactor   # review each proposed change interactively
fixguard report . --format html   # open .fixguard/reports/<run>.html
fixguard rollback latest          # undo the last run that changed files
```

Adopting it on an existing project:

```bash
fixguard baseline .               # record current findings in .fixguard-baseline.json (commit it)
fixguard hook install             # block commits that add new error/critical findings
fixguard scan . --changed main    # only what this branch changed
```

## Commands

| Command | Description |
|---------|-------------|
| `scan <path>` | Analyze; optionally fix (`--auto-fix`, `--mode`, `--ci`) |
| `report [path]` | Report for the latest run or `--run-id` (`--format markdown\|html\|json\|sarif`) |
| `rollback <run-id\|latest>` | Restore every file a run changed (`--dry-run`, `--path`, `--force`) |
| `apply [run-id]` | Apply proposals saved by a guided-refactor scan (`--yes`, `--dry-run`) |
| `heal <path>` | AI test-fix loop (`--ai-provider`, `--model`, `--dry-run`, `--keep-changes`) |
| `history [path]` | List previous runs and what they changed |
| `doctor [path]` | Check Node, Python, linters, git and AI providers |
| `init [path]` | Create `.fixguardrc.json` and add `.fixguard/` to `.gitignore` |
| `rules` | List the rules FixGuard can fix and how |
| `baseline [path]` | Record current findings so later scans report only new ones (`--output`) |
| `hook install\|uninstall [path]` | Git pre-commit hook that scans staged files (`--fail-on`, `--force`) |

Useful `scan` options:

| Option | Description |
|--------|-------------|
| `--format <fmt>` / `--output <file>` | Write a report as part of the scan (`markdown`, `html`, `json`, `sarif`, `summary`; stdout if no `--output`) |
| `--fail-on <severity>` | Exit 1 when a finding reaches `info`, `warning`, `error`, `critical` (or `none`) |
| `-y, --yes` | guided-refactor: apply every approved proposal without asking |
| `--no-tests` | Skip running the test suite during verification |
| `--changed [ref]` | Only report files changed since `ref` (default: uncommitted changes; branches use their merge-base) |
| `--staged` | Only report files staged for commit |
| `--baseline <file>` / `--no-baseline` | Use a specific baseline / show everything (default: `.fixguard-baseline.json` if present, in observe and CI modes) |
| `--python <path>` | Python interpreter to use |
| `-v` / `-q` | Show every finding / print only a one-line summary |

## Execution modes

| Mode | Description | Changes files | Interactive |
|------|-------------|---------------|-------------|
| `observe` | Read-only analysis (default) | ❌ | – |
| `safe-fix` | Applies fixes with confidence ≥ 0.9 to info/warning findings | ✅ | ❌ |
| `guided-refactor` | Proposes all fixes with confidence ≥ 0.6; asks before each one in a terminal, otherwise saves them for `fixguard apply` | ✅ on approval | ✅ |
| `ci` | Read-only; exits 1 when findings reach `failOn` (default `error`) | ❌ | ❌ |

## Configuration

`fixguard init` creates `.fixguardrc.json` (YAML `.fixguardrc.yml` also works):

```json
{
  "ignore": ["**/*.test.*", "fixtures/**"],
  "disabledRules": ["no-console"],
  "failOn": "error",
  "runTests": true,
  "python": "python3",
  "semgrep": { "enabled": "auto", "config": ["p/default"], "minConfidence": "medium" },
  "osvScanner": { "enabled": "auto" },
  "ai": { "provider": "ollama", "model": "codellama" }
}
```

`"auto"` runs Semgrep and OSV-Scanner when they are installed; `false` never runs them; `true` also warns when they are missing.

Add your own checks (each line of each matching file is tested; they work with suppression comments, baselines and `--fail-on`):

```json
{
  "customRules": [
    {
      "id": "no-prod-url",
      "pattern": "api\\.mycompany\\.com",
      "message": "Use the API_URL setting instead of the production URL",
      "severity": "error",
      "files": ["src/**"]
    }
  ]
}
```

Suppress a single finding inline:

```js
const legacy = a == b; // fixguard-ignore
const x = 1;           // fixguard-ignore: eqeqeq, no-var
// fixguard-ignore-next-line
eval(trustedCode);
```

## CI

### GitHub Action

```yaml
name: FixGuard
on: [pull_request]
permissions:
  contents: read
  pull-requests: write   # for the summary comment
jobs:
  fixguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: abhinyaay/fixgaurd@main    # pin to a release tag once one is published
        with:
          fail-on: error        # info | warning | error | critical | none
          # changed: auto       # pull requests: only the files they change
          # comment: 'true'     # post and update one summary comment
          # upload-sarif: 'true'  # also needs security-events: write
```

The action needs Node.js 18+ and Python 3.8+, which GitHub's Ubuntu and macOS runners already have. It writes the summary to the job page, posts one pull request comment and updates it on later pushes, and sets the outputs `exit-code`, `findings` and `sarif-file`. A committed `.fixguard-baseline.json` is honoured.

### Any CI

```yaml
- run: npm install -g fixguard
- run: fixguard scan . --ci --format sarif --output fixguard.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: fixguard.sarif
```

Only fail pull requests on what they change, and keep known issues out of the way:

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0                # --changed needs the base branch
- run: fixguard scan . --ci --changed origin/${{ github.base_ref }}
```

In `--quiet` / CI output, the findings that caused a failure are listed with `file:line:column`.

Exit codes: `0` success, `1` findings at or above the threshold (or a fix failed verification), `2` FixGuard itself failed.

## AI heal (optional)

```bash
ollama serve && ollama pull codellama     # free and local
fixguard heal .
fixguard heal . --ai-provider groq        # GROQ_API_KEY (free tier)
fixguard heal . --ai-provider anthropic   # ANTHROPIC_API_KEY
fixguard heal . --ai-provider openai      # OPENAI_API_KEY
```

For each failing test FixGuard finds the source file it tests, sends both to the model, and writes the returned file only if it is a complete file (not a snippet). If the suite ends up with more failures than it started with, all AI changes are rolled back.

## Core principles

1. **AI has zero authority** – tools and tests decide
2. **Every change is verifiable** – re-analysis plus your test suite
3. **Every change is reversible** – per-file backups and rollback
4. **Every action is logged** – `.fixguard/logs/<run-id>.json`
5. **If uncertain → report, don't guess**

## Development

```bash
npm install
npm run build
npm test              # TypeScript unit + integration tests (Jest)
npm run test:python   # Python layer tests (pytest)
npm run lint
```

See [DOCUMENTATION.md](./DOCUMENTATION.md) for the full reference and [CHANGELOG.md](./CHANGELOG.md) for what changed.

## License

MIT
