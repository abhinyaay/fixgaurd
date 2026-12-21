"""
Code Analyzer - Static and security analysis wrappers

Wraps external tools (ESLint, Ruff, Bandit, npm audit) and normalizes their
output into a common Finding format for the TypeScript orchestration layer.

When an external tool is missing or not configured, a small set of built-in,
dependency-free rules runs instead so a scan is never silently empty.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import (  # noqa: E402
    iter_files,
    local_node_bin,
    read_lines,
    tool_available,
)

JS_EXTENSIONS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
PY_EXTENSIONS = (".py", ".pyw")
SECRET_EXTENSIONS = JS_EXTENSIONS + PY_EXTENSIONS + (
    ".json", ".yaml", ".yml", ".env", ".toml", ".ini", ".cfg", ".properties",
    ".sh", ".rb", ".go", ".java", ".php", ".cs", ".tf",
)
TOOL_TIMEOUT = 300


@dataclass
class Finding:
    """Normalized finding format"""
    rule: str
    severity: str  # 'info', 'warning', 'error', 'critical'
    line: int
    column: int
    message: str
    file: str
    category: str = ""
    cwe: str = ""
    owasp: str = ""
    tool: str = ""


def health_check() -> bool:
    """Health check for the analyzer module"""
    return True


def tool_status(target: str = ".") -> dict:
    """Report which external analysis tools can be used for ``target``."""
    return {
        "python": sys.version.split()[0],
        "eslint": bool(local_node_bin(target, "eslint") or tool_available("eslint")),
        "ruff": tool_available("ruff"),
        "bandit": tool_available("bandit"),
        "npm": tool_available("npm"),
        "git": tool_available("git"),
    }


def analyze(file: str, language: str, analyzerType: str, ignore: list | None = None) -> list[dict]:
    """
    Run analysis on a file or directory

    Args:
        file: Path to analyze
        language: Programming language (typescript, javascript, python, ...)
        analyzerType: 'static', 'security' or 'secrets' (language-independent)
        ignore: optional glob patterns to skip

    Returns:
        List of findings in normalized format
    """
    ignore = ignore or []
    if analyzerType == "static":
        findings = run_static_analysis(file, language, ignore)
    elif analyzerType == "security":
        findings = run_security_analysis(file, language, ignore)
    elif analyzerType == "secrets":
        findings = run_secret_detection(file, ignore)
    else:
        raise ValueError(f"Unknown analyzerType: {analyzerType}")
    return [asdict(f) for f in findings]


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

def run_static_analysis(file: str, language: str, ignore: list) -> list[Finding]:
    if language in ("typescript", "javascript"):
        findings, ok = run_eslint(file)
        return findings if ok else run_builtin_rules(file, JS_EXTENSIONS, JS_LINT_RULES, ignore)
    if language == "python":
        findings, ok = run_ruff(file)
        return findings if ok else run_builtin_rules(file, PY_EXTENSIONS, PY_LINT_RULES, ignore, check_final_newline=True)
    return []


def run_security_analysis(file: str, language: str, ignore: list) -> list[Finding]:
    findings: list[Finding] = []
    if language in ("typescript", "javascript"):
        findings.extend(run_npm_audit(file))
        findings.extend(run_builtin_rules(file, JS_EXTENSIONS, JS_SECURITY_RULES, ignore))
    elif language == "python":
        bandit_findings, ok = run_bandit(file)
        findings.extend(bandit_findings if ok else run_builtin_rules(file, PY_EXTENSIONS, PY_SECURITY_RULES, ignore))
    return findings


def _workdir(path: str) -> str:
    return path if os.path.isdir(path) else (os.path.dirname(path) or ".")


# ---------------------------------------------------------------------------
# External tools. Each returns (findings, ran_successfully)
# ---------------------------------------------------------------------------

def run_eslint(file: str) -> tuple[list[Finding], bool]:
    """Run ESLint (only if installed - never downloads it)."""
    eslint = local_node_bin(file, "eslint") or ("eslint" if tool_available("eslint") else None)
    if not eslint:
        return [], False
    findings: list[Finding] = []
    try:
        result = subprocess.run(
            [eslint, "--format", "json", os.path.abspath(file)],
            capture_output=True, text=True, cwd=_workdir(file), timeout=TOOL_TIMEOUT,
        )
        # exit code 2 = configuration / crash (e.g. no eslint config found)
        if result.returncode == 2 or not result.stdout.strip():
            return [], False
        for file_result in json.loads(result.stdout):
            for msg in file_result.get("messages", []):
                findings.append(Finding(
                    rule=msg.get("ruleId") or "eslint-parse-error",
                    severity="error" if msg.get("severity") == 2 else "warning",
                    line=msg.get("line", 0) or 0,
                    column=msg.get("column", 0) or 0,
                    message=msg.get("message", ""),
                    file=file_result.get("filePath", file),
                    category="lint",
                    tool="eslint",
                ))
        return findings, True
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError):
        return [], False


def run_ruff(file: str) -> tuple[list[Finding], bool]:
    """Run Ruff linter for Python"""
    if not tool_available("ruff"):
        return [], False
    findings: list[Finding] = []
    try:
        result = subprocess.run(
            ["ruff", "check", "--output-format", "json", file],
            capture_output=True, text=True, timeout=TOOL_TIMEOUT,
        )
        if not result.stdout.strip():
            return [], result.returncode == 0
        for issue in json.loads(result.stdout):
            code = issue.get("code") or "ruff-syntax-error"
            # Undefined names and syntax errors break code at runtime.
            severity = "error" if code.startswith(("E9", "F82")) or code == "ruff-syntax-error" else "warning"
            findings.append(Finding(
                rule=code,
                severity=severity,
                line=(issue.get("location") or {}).get("row", 0),
                column=(issue.get("location") or {}).get("column", 0),
                message=issue.get("message", ""),
                file=issue.get("filename", file),
                category="lint",
                tool="ruff",
            ))
        return findings, True
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError):
        return [], False


def run_npm_audit(path: str) -> list[Finding]:
    """Run npm audit for dependency vulnerabilities (needs a lockfile)."""
    directory = _workdir(path)
    if not tool_available("npm"):
        return []
    if not any(os.path.exists(os.path.join(directory, f)) for f in ("package-lock.json", "npm-shrinkwrap.json")):
        return []
    findings: list[Finding] = []
    severity_map = {"critical": "critical", "high": "error", "moderate": "warning", "low": "info", "info": "info"}
    try:
        result = subprocess.run(
            ["npm", "audit", "--json"], capture_output=True, text=True, cwd=directory, timeout=120,
        )
        if not result.stdout.strip():
            return []
        vulnerabilities = json.loads(result.stdout).get("vulnerabilities", {})
        for name, vuln in vulnerabilities.items():
            titles, cwes = [], []
            for via in vuln.get("via", []):
                if isinstance(via, dict):
                    if via.get("title"):
                        titles.append(via["title"])
                    cwes.extend(via.get("cwe") or [])
                elif isinstance(via, str):
                    titles.append(f"via {via}")
            fix = vuln.get("fixAvailable")
            fix_hint = " (fix available: npm audit fix)" if fix else ""
            titles = list(dict.fromkeys(titles))
            summary = "; ".join(titles[:2]) + (f" (+{len(titles) - 2} more advisories)" if len(titles) > 2 else "")
            findings.append(Finding(
                rule=f"npm-audit-{name}",
                severity=severity_map.get(vuln.get("severity", "info"), "info"),
                line=0,
                column=0,
                message=f"Vulnerable dependency {name} ({vuln.get('range', '?')}): "
                        f"{summary or 'see npm audit'}{fix_hint}",
                file=os.path.join(directory, "package.json"),
                category="dependency",
                cwe=", ".join(dict.fromkeys(cwes)),
                owasp="A06:2021",
                tool="npm-audit",
            ))
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError):
        pass
    return findings


def run_bandit(path: str) -> tuple[list[Finding], bool]:
    """Run Bandit security scanner for Python"""
    if not tool_available("bandit"):
        return [], False
    findings: list[Finding] = []
    severity_map = {"HIGH": "error", "MEDIUM": "warning", "LOW": "info"}
    try:
        result = subprocess.run(
            ["bandit", "-f", "json", "-q", "-r", path,
             "-x", ",".join(["node_modules", ".venv", "venv", ".git", ".fixguard"])],
            capture_output=True, text=True, timeout=TOOL_TIMEOUT,
        )
        if not result.stdout.strip():
            return [], False
        for issue in json.loads(result.stdout).get("results", []):
            cwe = (issue.get("issue_cwe") or {}).get("id", "")
            findings.append(Finding(
                rule=issue.get("test_id", "unknown"),
                severity=severity_map.get(issue.get("issue_severity", "LOW"), "info"),
                line=issue.get("line_number", 0),
                column=issue.get("col_offset", 0) or 0,
                message=issue.get("issue_text", ""),
                file=issue.get("filename", path),
                category="security",
                cwe=f"CWE-{cwe}" if cwe else "",
                tool="bandit",
            ))
        return findings, True
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError):
        return [], False


# ---------------------------------------------------------------------------
# Built-in, dependency-free rules (fallback when tools are not installed)
# Each rule: (rule_id, regex, severity, message, category, cwe, owasp)
# ---------------------------------------------------------------------------

JS_LINT_RULES = [
    ("eqeqeq", r"[^=!<>]\s(==|!=)\s(?!=)(?!\s*(null|undefined)\b)", "warning",
     "Use '===' / '!==' instead of '==' / '!='", "lint", "", ""),
    ("no-var", r"^\s*(export\s+)?var\s+\w", "warning",
     "Unexpected var, use let or const instead", "lint", "", ""),
    ("no-debugger", r"^\s*debugger\s*;?\s*$", "error",
     "Unexpected 'debugger' statement", "lint", "", ""),
    ("no-console", r"^\s*console\.(log|debug|info|trace)\(.*\)\s*;?\s*$", "info",
     "Unexpected console statement", "lint", "", ""),
]

JS_SECURITY_RULES = [
    ("no-eval", r"(?<![\w.])eval\s*\(", "error",  # fixguard-ignore
     "eval() can execute arbitrary code", "security", "CWE-95", "A03:2021"),  # fixguard-ignore
    ("no-new-func", r"\bnew\s+Function\s*\(", "error",
     "new Function() can execute arbitrary code", "security", "CWE-95", "A03:2021"),
    ("child-process-injection", r"\b(exec|execSync)\s*\(\s*(`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)", "critical",
     "Shell command built from dynamic input (command injection risk)", "security", "CWE-78", "A03:2021"),
    ("insecure-random", r"Math\.random\(\).*\b(token|secret|password|salt|nonce|key)\b", "warning",
     "Math.random() is not cryptographically secure", "security", "CWE-338", "A02:2021"),
    ("tls-verification-disabled", r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0", "error",
     "TLS certificate verification is disabled", "security", "CWE-295", "A02:2021"),
]

PY_LINT_RULES = [
    ("E711", r"[=!]=\s*None\b", "warning",
     "Comparison to None should be 'is None' / 'is not None'", "lint", "", ""),
    ("E712", r"[=!]=\s*(True|False)\b", "warning",
     "Avoid equality comparisons to True/False", "lint", "", ""),
    ("E722", r"^\s*except\s*:", "warning",
     "Do not use bare 'except'", "lint", "", ""),
    ("W291", r"[ \t]+$", "info",
     "Trailing whitespace", "lint", "", ""),
]

PY_SECURITY_RULES = [
    ("B307", r"(?<![\w.])(eval|exec)\s*\(", "error",  # fixguard-ignore
     "Use of eval/exec can execute arbitrary code", "security", "CWE-95", "A03:2021"),  # fixguard-ignore
    ("B301", r"\bpickle\.loads?\s*\(", "warning",
     "pickle can execute arbitrary code when loading untrusted data", "security", "CWE-502", "A08:2021"),
    ("B602", r"subprocess\.\w+\(.*shell\s*=\s*True", "error",
     "subprocess call with shell=True (command injection risk)", "security", "CWE-78", "A03:2021"),
    ("B506", r"\byaml\.load\s*\((?!.*Loader\s*=\s*yaml\.SafeLoader)(?!.*SafeLoader)", "warning",
     "yaml.load without SafeLoader can construct arbitrary objects", "security", "CWE-20", "A08:2021"),
    ("B501", r"verify\s*=\s*False", "error",
     "TLS certificate verification is disabled", "security", "CWE-295", "A02:2021"),
    ("B324", r"hashlib\.(md5|sha1)\s*\(", "info",
     "Weak hash function (fine for checksums, not for passwords)", "security", "CWE-327", "A02:2021"),
]


def _strip_comment(line: str, ext: str) -> str:
    stripped = line.lstrip()
    if ext in PY_EXTENSIONS:
        return "" if stripped.startswith("#") else line
    if stripped.startswith(("//", "/*", "*")):
        return ""
    return line


STRING_RE = re.compile(r"""("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*`)""")


def blank_strings(line: str) -> str:
    """Replace the contents of string literals with spaces (keeps columns)."""
    return STRING_RE.sub(lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[-1], line)


def run_builtin_rules(
    path: str,
    extensions: tuple[str, ...],
    rules: list[tuple],
    ignore: list,
    check_final_newline: bool = False,
) -> list[Finding]:
    findings: list[Finding] = []
    compiled = [(r[0], re.compile(r[1])) + r[2:] for r in rules]
    for filepath in iter_files(path, extensions, ignore):
        lines = read_lines(filepath)
        if lines is None:
            continue
        ext = os.path.splitext(filepath)[1]
        for line_num, raw in enumerate(lines, 1):
            line = _strip_comment(raw.rstrip("\r\n"), ext)
            if not line:
                continue
            code_only = blank_strings(line)
            for rule, regex, severity, message, category, cwe, owasp in compiled:
                # Lint rules look at code only; security rules may need strings
                match = regex.search(code_only if category == "lint" else line)
                if match:
                    findings.append(Finding(
                        rule=rule, severity=severity, line=line_num, column=match.start() + 1,
                        message=message, file=filepath, category=category, cwe=cwe, owasp=owasp,
                        tool="fixguard-builtin",
                    ))
        if check_final_newline and lines and not lines[-1].endswith("\n"):
            findings.append(Finding(
                rule="W292", severity="info", line=len(lines), column=len(lines[-1]) + 1,
                message="No newline at end of file", file=filepath, category="lint",
                tool="fixguard-builtin",
            ))
    return findings


# ---------------------------------------------------------------------------
# Secret detection (language independent)
# ---------------------------------------------------------------------------

SECRET_PATTERNS = [
    (r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY", "Private Key"),
    (r"\bAKIA[0-9A-Z]{16}\b", "AWS Access Key"),
    (r"(?i)aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*[\"']?[A-Za-z0-9/+=]{40}", "AWS Secret Key"),
    (r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", "GitHub Token"),
    (r"\bgithub_pat_[A-Za-z0-9_]{50,}\b", "GitHub Token"),
    (r"\bsk-ant-[A-Za-z0-9_\-]{20,}", "Anthropic API Key"),
    (r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}", "OpenAI API Key"),
    (r"\bgsk_[A-Za-z0-9]{40,}\b", "Groq API Key"),
    (r"\bxox[abpors]-[A-Za-z0-9-]{10,}", "Slack Token"),
    (r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}", "Stripe Live Key"),
    (r"\bAIza[0-9A-Za-z_\-]{35}\b", "Google API Key"),
    (r"(?i)\b(api[_-]?key|apikey|access[_-]?token|auth[_-]?token)\b[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_\-]{20,})[\"']", "API Key"),
    (r"(?i)\b(secret|password|passwd|pwd)\b[\"']?\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']", "Secret/Password"),
]

# Values that are obviously placeholders, not real secrets.
PLACEHOLDER_RE = re.compile(
    r"(?i)(your[_-]?|example|changeme|change[_-]?me|placeholder|xxxx|dummy|sample|<[^>]+>|\$\{|\{\{|redacted|\*{4,})"
)
ENV_REFERENCE_RE = re.compile(r"process\.env|os\.environ|os\.getenv|getenv\(|ENV\[|System\.getenv")


def run_secret_detection(path: str, ignore: list | None = None) -> list[Finding]:
    """Detect hardcoded secrets and API keys. The secret itself is never reported."""
    findings: list[Finding] = []
    compiled = [(re.compile(p), kind) for p, kind in SECRET_PATTERNS]

    for filepath in iter_files(path, SECRET_EXTENSIONS, ignore):
        base = os.path.basename(filepath)
        if base.endswith((".example", ".sample", ".template")):
            continue
        lines = read_lines(filepath)
        if lines is None:
            continue
        for line_num, line in enumerate(lines, 1):
            if ENV_REFERENCE_RE.search(line):
                continue
            for regex, kind in compiled:
                match = regex.search(line)
                if not match:
                    continue
                value = match.group(match.lastindex) if match.lastindex else match.group(0)
                if PLACEHOLDER_RE.search(value):
                    continue
                findings.append(Finding(
                    rule="secret-detection",
                    severity="critical",
                    line=line_num,
                    column=match.start() + 1,
                    message=f"Potential hardcoded {kind} detected",
                    file=filepath,
                    category="security",
                    cwe="CWE-798",
                    owasp="A07:2021",
                    tool="fixguard-secrets",
                ))
                break  # one finding per line is enough
    return findings
