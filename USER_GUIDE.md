# FixGuard User Guide

> **Safe Code Evolution. Zero Guesswork.**

---

## Quick Start

```bash
# Scan your project
fixguard scan .

# Auto-fix low-risk issues
fixguard scan . --auto-fix

# AI-powered healing (requires Ollama)
fixguard heal .
```

---

## Commands Overview

| Command | Description |
|---------|-------------|
| `fixguard scan` | Analyze code for issues |
| `fixguard heal` | AI-powered test & fix loop |
| `fixguard report` | Generate reports |
| `fixguard rollback` | Revert changes (`rollback latest`) |
| `fixguard apply` | Apply proposals from a guided-refactor scan |
| `fixguard history` | List previous runs |
| `fixguard doctor` | Check installed tools |
| `fixguard init` | Create a config file |
| `fixguard rules` | List fixable rules |

See [DOCUMENTATION.md](./DOCUMENTATION.md) for every option, the config file and inline `fixguard-ignore` comments.

---

## 1. Scan Command

Analyze your codebase for issues.

### Basic Usage

```bash
# Read-only analysis
fixguard scan .

# Scan specific directory
fixguard scan ./src
```

### Modes

```bash
# Observe (default) - read-only
fixguard scan .

# Auto-fix low-risk issues
fixguard scan . --auto-fix

# Guided refactor - propose all fixes
fixguard scan . --mode=guided-refactor

# CI mode - strict, non-interactive
fixguard scan . --ci
```

### Options

| Flag | Description |
|------|-------------|
| `--auto-fix` | Apply low-risk fixes automatically |
| `--mode <mode>` | observe, safe-fix, guided-refactor, ci |
| `--ci` | CI mode for pipelines |
| `-v, --verbose` | Detailed output |
| `-q, --quiet` | Minimal output |

### Example Output

```
🔍 FixGuard
   Mode: observe
   Path: .

✔ Snapshot created
✔ Environment detected: typescript, javascript
✔ Static analysis complete: 5 findings
✔ Security hardening analysis complete

📋 Summary
   Run ID: abc123-def456
   Findings: 5
   Patches Applied: 0
   Patches Proposed: 0

💬 Feedback: https://fixgaurd.online/feedback
```

---

## 2. Heal Command

AI-powered test generation and fix loop.

### Basic Usage

```bash
# Use Ollama (default, local)
fixguard heal .

# Use cloud AI
fixguard heal . --ai-provider=groq
```

### Options

| Flag | Description | Default |
|------|-------------|---------|
| `--ai-provider` | ollama, groq, openai, anthropic | ollama |
| `--model` | AI model name | per provider (ollama: codellama) |
| `--max-iterations` | Max fix attempts | 5 |
| `--dry-run` | Preview only | false |

### AI Providers

```bash
# Ollama (local, free)
fixguard heal .

# Groq (cloud, free tier)
export GROQ_API_KEY=gsk-...
fixguard heal . --ai-provider=groq

# OpenAI (cloud, paid)
export OPENAI_API_KEY=sk-...
fixguard heal . --ai-provider=openai --model=gpt-4o

# Anthropic (cloud, paid)
export ANTHROPIC_API_KEY=sk-ant-...
fixguard heal . --ai-provider=anthropic
```

### How It Works

```
1. Create safety snapshot
2. Run existing tests
3. If failures → AI generates fix
4. Apply fix
5. Re-run tests
6. Repeat until pass (max 5 iterations)
```

---

## 3. Report Command

Generate analysis reports.

### Basic Usage

```bash
# Markdown report (default)
fixguard report .

# JSON report
fixguard report . --format=json

# SARIF report (for GitHub/GitLab)
fixguard report . --format=sarif
```

### Options

| Flag | Description |
|------|-------------|
| `--format` | markdown, json, sarif |
| `--output` | Output file path |
| `--run-id` | Report for specific run |

### Examples

```bash
# Save to file
fixguard report . --output=./reports/scan.md

# Generate SARIF for CI
fixguard report . --format=sarif --output=results.sarif
```

---

## 4. Rollback Command

Revert changes from a previous run.

### Usage

```bash
# Rollback by run ID
fixguard rollback abc123-def456

# Preview what would be restored
fixguard rollback abc123-def456 --dry-run
```

Run IDs are shown after each scan/heal operation.

---

## What FixGuard Detects

### Code Quality
- ❌ Unused variables
- ❌ Missing semicolons
- ❌ `==` instead of `===`
- ❌ Console statements
- ❌ Trailing whitespace

### Security Issues
- 🔐 Hardcoded secrets (API keys, passwords)
- 🔐 SQL injection vulnerabilities
- 🔐 XSS vulnerabilities
- 🔐 Missing input validation

### Supported Languages

| Language | Analysis | Fixes |
|----------|----------|-------|
| JavaScript | ✅ | ✅ |
| TypeScript | ✅ | ✅ |
| Python | ✅ | ✅ |
| Go | ✅ | 🔜 |
| Rust | ✅ | 🔜 |

---

## CI/CD Integration

### GitHub Actions

```yaml
name: FixGuard

on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - run: npm install -g fixguard
      - run: fixguard scan . --ci
```

### GitLab CI

```yaml
fixguard:
  image: node:20
  script:
    - npm install -g fixguard
    - fixguard scan . --ci
```

### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success (no findings at or above the threshold) |
| 1 | Findings at or above `failOn` / `--fail-on`, or fixes failed verification and were rolled back |
| 2 | FixGuard could not run (bad path, missing Python, invalid config) |

---

## Project Structure

After running FixGuard:

```
your-project/
├── .fixguard/
│   ├── logs/           # Run logs (JSON)
│   ├── runs/           # Scan results (report/history/apply)
│   ├── snapshots/      # Original copies of modified files
│   └── reports/        # Generated reports
```

---

## Environment Variables

| Variable | Description |
|----------|-------------|
| `OPENAI_API_KEY` | OpenAI API key |
| `ANTHROPIC_API_KEY` | Anthropic API key |
| `GROQ_API_KEY` | Groq API key |
| `FIXGUARD_DEBUG` | Enable debug logging |

---

## Tips & Best Practices

1. **Start with observe mode** before auto-fixing
2. **Use rollback** if fixes cause issues
3. **Run in CI** to catch issues early
4. **Use Ollama** for free, private AI healing
5. **Check run logs** in `.fixguard/logs/`

---

## Getting Help

```bash
# General help
fixguard --help

# Command-specific help
fixguard scan --help
fixguard heal --help
fixguard report --help
fixguard rollback --help
```

---

## Links

- **Feedback:** https://fixgaurd.online/feedback
- **Issues:** https://github.com/abhinyaay/fixgaurd/issues
- **Documentation:** [DOCUMENTATION.md](./DOCUMENTATION.md)
- **Installation:** [INSTALLATION.md](./INSTALLATION.md)
