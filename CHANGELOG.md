# Changelog

## 0.4.0

### Added
- **GitHub Action** (`uses: abhinyaay/fixgaurd@…`): scans pull requests (only the files they change by default), writes the job summary, posts one summary comment and keeps it updated, optionally uploads SARIF, and fails on new problems. Outputs `exit-code`, `findings`, `sarif-file`. CI runs the action against this repository.
- **Custom rules** in the config file (`customRules`): project-specific regex checks with id, message, severity, file globs, flags, category, CWE/OWASP. Validated when the config loads; listed by `fixguard rules`.
- **Every test suite is verified.** Projects with, say, both `node --test` and pytest run both, and each suite is compared with its own baseline. Before, only the first suite ran, so a fix that broke the other one was kept.
- **Kubernetes checks**: privileged containers, privilege escalation, running as root, host network/PID/IPC, `hostPath` volumes, dangerous capabilities, unpinned images, workloads without resource limits.
- **Terraform checks**: public buckets, disabled public access blocks, public databases, ingress from `0.0.0.0/0` (an error for SSH, RDP and database ports), unencrypted storage, disabled logging.
- **Go**: `go vet` when Go is installed (offline, `GOPROXY=off`), plus built-in security rules (SQL built from strings, `InsecureSkipVerify`, `sh -c`, weak hashes, servers without timeouts).
- **Shell scripts**: ShellCheck when installed, otherwise built-in rules (`rm -rf "$VAR"`, unquoted tests, no `set -e`, backticks) and security rules (`curl | sh`, `eval`, `chmod 777`, `curl -k`).
- **Python dependency audit** with `pip-audit` when installed: pinned lines of `requirements*.txt` are checked for known vulnerabilities, without installing anything.
- **Fix for mutable default arguments** (`B006`, guided-refactor): `items=[]` → `items=None` plus `if items is None: items = []`.
- `summary` report format (short markdown for pull request comments and job summaries).
- **Semgrep** when installed: one run over the whole project (metrics off) adds rules for Java, Ruby, PHP, C#, Rust, Kotlin, GitHub Actions and more. Uses the project's `.semgrep.yml` / `.semgrep/`, else `p/default`; configurable with `semgrep.config`. Low-confidence rules are hidden by default (`semgrep.minConfidence`), and findings that repeat another tool's (same line and CWE) are dropped.
- **OSV-Scanner** when installed: checks every lockfile it understands (npm, PyPI, Go, Cargo, Maven, RubyGems, Composer, NuGet, ...) against the OSV database, including indirect dependencies, and reports the version that fixes each package. It replaces `npm audit` and `pip-audit` when it runs.
- `semgrep` and `osvScanner` config options (`"auto"`, `true`, `false`).
- `fixguard doctor` reports pip-audit, Go, ShellCheck, Semgrep and OSV-Scanner.

### Fixed
- `--changed` counted FixGuard's own `.fixguard/` files as changed files.

## 0.3.0

### Added
- `fixguard baseline`: record current findings in `.fixguard-baseline.json` so scans and CI only report new ones. Findings are matched by file, rule and line text, so they survive code moving. `scan --baseline <file>` / `--no-baseline`.
- `scan --changed [ref]` and `--staged`: only report files changed since a git ref (branches compare with their merge-base), uncommitted work, or the staged files.
- `fixguard hook install|uninstall`: a git pre-commit hook that blocks commits with new serious findings in the staged files. Keeps and restores an existing hook.
- Dockerfile and docker-compose checks: unpinned/`latest` base images, running as root, `curl | sh`, secrets in `ENV`/`ARG`, `ADD` from URLs, privileged containers, mounted Docker socket.
- Built-in Python rules: unused imports (`F401`, when Ruff is missing), mutable default arguments (`B006`, always), Flask `debug=True` (`B201`), binding to all interfaces (`B104`).
- Built-in JS rules (when ESLint is missing): unused variables, missing semicolons (only in files that use semicolons), reflected XSS from `req.query/params/body` written to the response.
- Secret detection: names such as `SECRET_KEY`, `DB_PASSWORD`, `app.config['SECRET_KEY']`, and `KEY=value` lines in `.env` files. Git-ignored `.env` files are skipped (that is where secrets belong); values that are just environment variable names are not reported.
- Security fixes (guided-refactor): `yaml.safe_load`, re-enable TLS verification, Flask debug from `FLASK_DEBUG`.
- Node's built-in test runner (`node --test`) is detected and its results parsed.
- Quiet and CI output list the findings that caused a non-zero exit.

### Fixed
- Moving a secret to an environment variable mangled upper-case names (`API_KEY` became `A_P_I__K_E_Y`).
- Python secret fixes produced `os.environ.get(...)` in files without `import os`; they are now only proposed when `os` is imported.
- The unused-import fix could remove an import that an earlier fix in the same run had started using (caught by verification and rolled back; now prevented).
- Two fixes reported for the same line could be applied to the wrong line; only the first is applied per run.
- A test command that failed with unreadable output was counted as "0 failed", so a broken suite could look clean.
- Column numbers from the hardening review were 0-based; all columns are now 1-based.
- CI: Python 3.9 is not available on the newest Ubuntu runner image; that job now runs on Ubuntu 22.04.
- Removed unused imports in FixGuard's own Python layer (found and fixed by FixGuard).

## 0.2.0

### Fixed
- **Rollback could destroy uncommitted work.** Snapshots used `git reset --hard` / a stash that had already been popped. Snapshots now back up each file before FixGuard modifies it and rollback restores exactly those files. Rollback refuses to overwrite files edited after the run unless `--force` is passed.
- Non-git projects could not be rolled back at all (the file backup was a no-op).
- Rollback and reports looked in the current directory instead of the scanned directory.
- Verification was simulated (`10/10 tests passed`). It now re-runs the analysis and the real test suite and compares with a pre-fix baseline; regressions trigger an automatic rollback.
- Verification failed on any pre-existing critical finding, so fixes could never be kept in such projects.
- Patches generated by the Python layer were never applied: the unified diff was malformed (`lineterm=''`), so the hunk header was skipped. Patches now carry the full new content plus a hash of the original, and stale patches are refused.
- Several fixes in one file used out-of-date line numbers after the first fix. Fixes are now generated bottom-up per file.
- The Python bridge embedded JSON arguments inside Python source code (broken by quotes/backslashes in paths, and a code-injection risk). Arguments now go through stdin to an allow-listed runner.
- Findings were never printed during a scan, security-hardening findings were discarded, and secret findings were duplicated once per detected language.
- TypeScript was "detected" in every project with a `package.json`.
- Scans walked `node_modules`, `.git`, virtualenvs and FixGuard's own `.fixguard` logs.
- pytest results were misread when failures were listed before passes (failing suites reported as passing), and coloured output broke parsing. Jest results were read from stdout although they were written to a file.
- `heal` wrote the AI's rewrite of the *test* file over the *source* file, and accepted partial snippets as whole files.
- `heal --ai-provider openai|anthropic|groq` sent the Ollama model name (`codellama`) to those APIs. Each provider now has its own default model; outdated defaults were updated.
- Safety checks rejected fixes because a sensitive word appeared in unchanged context lines.
- SARIF output had duplicate rule ids and `unknown` file locations; reports were missing non-security findings and always said mode `observe`.
- `chalk@5` / `ora@7` are ESM-only and failed to load on Node 18/20 under CommonJS; replaced with CommonJS-compatible versions.
- The npm package did not include the Python layer.
- Python 3.9 compatibility (`X | None` annotations).
- `--verbose`, `--quiet` and `--config` were accepted but ignored.
- Dependency advisories: removed `simple-git` (critical RCE advisories), `uuid` and `glob`; updated dev dependencies. `npm audit` reports 0 vulnerabilities.

### Added
- Built-in JavaScript/TypeScript and Python lint and security rules used when ESLint/Ruff/Bandit are not installed.
- Broader secret detection (OpenAI project keys, Anthropic, Groq, Slack, Stripe, Google, private keys) with placeholder and environment-variable awareness.
- New security rules: command injection, `new Function`, disabled TLS verification, unsafe `yaml.load`, `pickle`, weak hashes.
- Configuration file (`.fixguardrc.json` / `.yml`): ignore globs, disabled rules, `failOn`, `runTests`, Python path, AI defaults.
- Inline suppression comments: `fixguard-ignore`, `fixguard-ignore: rule`, `fixguard-ignore-next-line`.
- Interactive approval in `guided-refactor` (`y/N/a/q` with coloured diff), `--yes`, and the new `apply` command for saved proposals.
- New commands: `doctor`, `init`, `history`, `rules`, `apply`.
- HTML report format; `scan --format/--output`; `--fail-on`; `--no-tests`; `--python`.
- `rollback latest`, run-id prefixes, `--path`, `--force`, dry-run file list.
- `heal`: `--base-url`, `--keep-changes`, automatic rollback when tests get worse, Mocha / Vitest / go test result parsing.
- Programmatic API (`require('fixguard')`).
- Test suites: 59 Jest tests (unit + end-to-end) and 22 pytest tests; CI workflow on Node 18/20/22 and Python 3.9/3.12; publish workflow now runs the tests.
