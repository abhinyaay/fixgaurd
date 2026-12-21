"""
Code Analyzer - Static and security analysis wrappers

Wraps external tools (ESLint, Ruff, Bandit, npm audit) and normalizes their
output into a common Finding format for the TypeScript orchestration layer.

When an external tool is missing or not configured, a small set of built-in,
dependency-free rules runs instead so a scan is never silently empty.
"""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import (  # noqa: E402
    DEFAULT_EXCLUDED_DIRS,
    git_ignored,
    is_ignored,
    iter_files,
    local_node_bin,
    read_lines,
    tool_available,
)

JS_EXTENSIONS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
PY_EXTENSIONS = (".py", ".pyw")
GO_EXTENSIONS = (".go",)
SHELL_EXTENSIONS = (".sh", ".bash")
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
        "go": tool_available("go"),
        "shellcheck": tool_available("shellcheck"),
        "pip_audit": tool_available("pip-audit"),
        "semgrep": tool_available("semgrep"),
        "osv_scanner": tool_available("osv-scanner"),
        "git": tool_available("git"),
    }


def analyze(file: str, language: str, analyzerType: str, ignore: list | None = None,
            options: dict | None = None) -> list[dict]:
    """
    Run analysis on a file or directory

    Args:
        file: Path to analyze
        language: Programming language (typescript, javascript, python, ...)
        analyzerType: 'static', 'security', 'secrets', 'infra', 'semgrep' or
            'dependencies' (the last four are language-independent)
        ignore: optional glob patterns to skip
        options: 'semgrepConfigs' (list) and 'semgrepMinConfidence' ("low",
            "medium", "high") for semgrep; 'skipDependencyAudit' (bool) for
            security, set when OSV-Scanner covers dependencies

    Returns:
        List of findings in normalized format
    """
    ignore = ignore or []
    options = options or {}
    if analyzerType == "static":
        findings = run_static_analysis(file, language, ignore)
    elif analyzerType == "security":
        findings = run_security_analysis(file, language, ignore, bool(options.get("skipDependencyAudit")))
    elif analyzerType == "secrets":
        findings = run_secret_detection(file, ignore)
    elif analyzerType == "infra":
        findings = run_infra_checks(file, ignore)
    elif analyzerType == "semgrep":
        findings = run_semgrep(file, ignore, options.get("semgrepConfigs") or [],
                               str(options.get("semgrepMinConfidence") or "medium"))
    elif analyzerType == "dependencies":
        findings = run_osv_scanner(file, ignore)
    else:
        raise ValueError(f"Unknown analyzerType: {analyzerType}")
    return [asdict(f) for f in findings]


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

def run_static_analysis(file: str, language: str, ignore: list) -> list[Finding]:
    if language in ("typescript", "javascript"):
        findings, ok = run_eslint(file)
        if ok:
            return findings
        return run_builtin_rules(file, JS_EXTENSIONS, JS_LINT_RULES, ignore) + run_js_heuristics(file, ignore)
    if language == "python":
        findings, ok = run_ruff(file)
        if not ok:
            findings = run_builtin_rules(file, PY_EXTENSIONS, PY_LINT_RULES, ignore, check_final_newline=True)
        # Ruff's default rule set has no mutable-default check, so this always runs
        return findings + run_python_ast_rules(file, ignore, unused_imports=not ok)
    if language == "go":
        return run_go_vet(file, ignore)[0]
    if language == "shell":
        findings, ok = run_shellcheck(file, ignore)
        # ShellCheck covers quoting and backticks, but not `rm -rf "$VAR"` (only "$VAR/")
        # or scripts without `set -e`, so those built-in checks always run
        rules = SHELL_LINT_RULES if not ok else [r for r in SHELL_LINT_RULES if r[0] in SHELL_RULES_NOT_IN_SHELLCHECK]
        return findings + run_builtin_rules(file, SHELL_EXTENSIONS, rules, ignore) + \
            run_shell_strict_mode_check(file, ignore)
    return []


def run_security_analysis(file: str, language: str, ignore: list, skip_dependency_audit: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    if language in ("typescript", "javascript"):
        if not skip_dependency_audit:
            findings.extend(run_npm_audit(file))
        findings.extend(run_builtin_rules(file, JS_EXTENSIONS, JS_SECURITY_RULES, ignore))
    elif language == "python":
        bandit_findings, ok = run_bandit(file)
        findings.extend(bandit_findings if ok else run_builtin_rules(file, PY_EXTENSIONS, PY_SECURITY_RULES, ignore))
        if not skip_dependency_audit:
            findings.extend(run_pip_audit(file, ignore))
    elif language == "go":
        findings.extend(run_builtin_rules(file, GO_EXTENSIONS, GO_SECURITY_RULES, ignore))
    elif language == "shell":
        findings.extend(run_builtin_rules(file, SHELL_EXTENSIONS, SHELL_SECURITY_RULES, ignore))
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
    ("reflected-xss", r"\bres\.(send|write|end)\s*\(.*\breq\.(query|params|body)\b", "error",
     "Request data is written straight into the response (reflected XSS)", "security", "CWE-79", "A03:2021"),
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
    ("B201", r"\.run\s*\(.*\bdebug\s*=\s*True\b", "error",
     "App runs with debug=True (exposes an interactive debugger)", "security", "CWE-94", "A05:2021"),
    ("B104", r"\bhost\s*=\s*['\"]0\.0\.0\.0['\"]", "warning",
     "Server binds to all network interfaces", "security", "CWE-605", "A05:2021"),
]


def _strip_comment(line: str, ext: str) -> str:
    stripped = line.lstrip()
    if ext in PY_EXTENSIONS or ext in SHELL_EXTENSIONS:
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
            # Shell variables live inside "..." so shell rules always see the raw line
            code_only = line if ext in SHELL_EXTENSIONS else blank_strings(line)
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
    (r"(?i)\b\w*(api[_-]?key|apikey|access[_-]?token|auth[_-]?token)\w*\b[\"']?\]?\s*[:=]\s*[\"']([A-Za-z0-9_\-]{20,})[\"']", "API Key"),
    (r"(?i)\b\w*(secret|password|passwd|pwd)\w*\b[\"']?\]?\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']", "Secret/Password"),
]

# Values that are obviously placeholders, not real secrets.
PLACEHOLDER_RE = re.compile(
    r"(?i)(your[_-]?|example|changeme|change[_-]?me|placeholder|xxxx|dummy|sample|<[^>]+>|\$\{|\{\{|redacted|\*{4,})"
)
# KEY=value lines in .env files (values are usually unquoted)
ENV_FILE_SECRET_RE = re.compile(
    r"(?i)^\s*(?:export\s+)?([A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD|CREDENTIALS?)[A-Z0-9_]*)\s*=\s*[\"']?([^\"'\s#]{8,})"
)
# Values that name an environment variable instead of holding a secret
ENV_NAME_VALUE_RE = re.compile(r"^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$")
ENV_REFERENCE_RE = re.compile(r"process\.env|os\.environ|os\.getenv|getenv\(|ENV\[|System\.getenv")


def run_secret_detection(path: str, ignore: list | None = None) -> list[Finding]:
    """Detect hardcoded secrets and API keys. The secret itself is never reported."""
    findings: list[Finding] = []
    compiled = [(re.compile(p), kind) for p, kind in SECRET_PATTERNS]

    for filepath in iter_files(path, (), ignore):
        base = os.path.basename(filepath)
        is_env_file = base == ".env" or base.startswith(".env.")
        if not (is_env_file or filepath.endswith(SECRET_EXTENSIONS)):
            continue
        if base.endswith((".example", ".sample", ".template")):
            continue
        # A git-ignored .env file is exactly where secrets belong
        if is_env_file and git_ignored(filepath):
            continue
        lines = read_lines(filepath)
        if lines is None:
            continue
        for line_num, line in enumerate(lines, 1):
            if ENV_REFERENCE_RE.search(line):
                continue
            patterns = compiled + ([(ENV_FILE_SECRET_RE, "secret in a .env file that git does not ignore")] if is_env_file else [])
            for regex, kind in patterns:
                match = regex.search(line)
                if not match:
                    continue
                value = match.group(match.lastindex) if match.lastindex else match.group(0)
                if PLACEHOLDER_RE.search(value) or ENV_NAME_VALUE_RE.match(value):
                    continue
                findings.append(Finding(
                    rule="secret-detection",
                    severity="critical",
                    line=line_num,
                    column=match.start() + 1,
                    message=(f"Potential hardcoded {kind} detected" if kind[0].isupper()
                             else f"Potential {kind}"),
                    file=filepath,
                    category="security",
                    cwe="CWE-798",
                    owasp="A07:2021",
                    tool="fixguard-secrets",
                ))
                break  # one finding per line is enough
    return findings


# ---------------------------------------------------------------------------
# Python AST rules (unused imports, mutable default arguments)
# ---------------------------------------------------------------------------

MUTABLE_CALLS = {"list", "dict", "set", "defaultdict", "OrderedDict", "deque"}


def _is_mutable_default(node: ast.AST) -> bool:
    if isinstance(node, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)):
        return True
    if isinstance(node, ast.Call):
        func = node.func
        name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
        return name in MUTABLE_CALLS
    return False


def _names_in_all(tree: ast.Module) -> set[str]:
    exported: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Name) and t.id == "__all__" for t in targets):
                for elt in getattr(node.value, "elts", []):
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        exported.add(elt.value)
    return exported


def _unused_imports(tree: ast.Module, source: str, filepath: str) -> list[Finding]:
    """Module-level imports whose name never appears again (conservative)."""
    if os.path.basename(filepath) == "__init__.py":
        return []  # imports there are usually re-exports
    used: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            used.add(node.id)
        elif isinstance(node, ast.Attribute):
            root = node
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name):
                used.add(root.id)
    used |= _names_in_all(tree)
    # Names used only inside string annotations still count as used
    string_words = set(re.findall(r"[A-Za-z_]\w*", " ".join(
        n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
    )))

    lines = source.splitlines()
    findings: list[Finding] = []
    for node in tree.body:  # only top-level imports; try/except imports are probes
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            continue
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        line_text = lines[node.lineno - 1] if node.lineno - 1 < len(lines) else ""
        if "noqa" in line_text:
            continue
        for alias in node.names:
            if alias.name == "*":
                continue
            bound = alias.asname or (alias.name.split(".")[0] if isinstance(node, ast.Import) else alias.name)
            if bound in used or bound in string_words:
                continue
            findings.append(Finding(
                rule="F401", severity="warning", line=node.lineno, column=(node.col_offset or 0) + 1,
                message=f"'{alias.name}' imported but unused", file=filepath, category="lint",
                tool="fixguard-builtin",
            ))
    return findings


def run_python_ast_rules(path: str, ignore: list, unused_imports: bool = True) -> list[Finding]:
    findings: list[Finding] = []
    for filepath in iter_files(path, PY_EXTENSIONS, ignore):
        lines = read_lines(filepath)
        if lines is None:
            continue
        source = "".join(lines)
        try:
            tree = ast.parse(source, filename=filepath)
        except (SyntaxError, ValueError):
            continue
        if unused_imports:
            findings.extend(_unused_imports(tree, source, filepath))
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
            for default in defaults:
                if _is_mutable_default(default):
                    findings.append(Finding(
                        rule="B006", severity="warning", line=default.lineno, column=default.col_offset + 1,
                        message="Mutable default argument is shared between calls; default to None instead",
                        file=filepath, category="lint", tool="fixguard-builtin",
                    ))
    return findings


# ---------------------------------------------------------------------------
# JS heuristics used when ESLint is not installed
# ---------------------------------------------------------------------------

DECLARATION_RE = re.compile(r"^\s*(const|let|var)\s+([A-Za-z_$][\w$]*)\s*=")
# Lines that are a complete simple statement when they end without ';'
SEMI_CANDIDATE_RE = re.compile(
    r"^\s*(return\b.*|throw\b.*|(const|let|var)\s+[\w$]+\s*=.*|[\w$.\[\]]+\s*=[^=>].*|[\w$.]+\(.*\))$"
)
CONTINUATION_START = tuple(".?:+-*/%&|,)]=<>([`")
CONTINUATION_END = tuple(",+-*/%&|=(<>[?:\\!")


def _uses_semicolons(code_lines: list[str]) -> bool:
    """True when the file's style is to end statements with ';'."""
    ends = [ln.rstrip() for ln in code_lines if SEMI_CANDIDATE_RE.match(ln.rstrip().rstrip(";"))]
    if len(ends) < 3:
        return False
    with_semi = sum(1 for ln in ends if ln.endswith(";"))
    return with_semi / len(ends) >= 0.6


def run_js_heuristics(path: str, ignore: list) -> list[Finding]:
    """Unused variables and missing semicolons, conservatively."""
    findings: list[Finding] = []
    for filepath in iter_files(path, JS_EXTENSIONS, ignore):
        lines = read_lines(filepath)
        if lines is None:
            continue
        ext = os.path.splitext(filepath)[1]
        raw_text = "".join(lines)
        code = [blank_strings(_strip_comment(line.rstrip("\r\n"), ext)) for line in lines]

        # no-unused-vars: the name never appears anywhere else in the file,
        # including inside strings/templates (so `${name}` counts as a use).
        for idx, line in enumerate(code):
            match = DECLARATION_RE.match(line)
            if not match or "export" in line.split(match.group(1))[0]:
                continue
            name = match.group(2)
            if name.startswith("_"):
                continue
            if len(re.findall(r"(?<![\w$])" + re.escape(name) + r"(?![\w$])", raw_text)) == 1:
                findings.append(Finding(
                    rule="no-unused-vars", severity="warning", line=idx + 1, column=match.start(2) + 1,
                    message=f"'{name}' is assigned a value but never used", file=filepath,
                    category="lint", tool="fixguard-builtin",
                ))

        if not _uses_semicolons(code):
            continue
        for idx, line in enumerate(code):
            body = line.rstrip()
            if not body or body.endswith((";", "{", "}")) or body.endswith(CONTINUATION_END + ("{",)):
                continue
            if not SEMI_CANDIDATE_RE.match(body) or body.count("(") != body.count(")") \
                    or body.count("[") != body.count("]") or body.count("{") != body.count("}"):
                continue
            prev = next((c.rstrip() for c in reversed(code[:idx]) if c.strip()), "")
            if prev.endswith(CONTINUATION_END):
                continue
            following = next((c.strip() for c in code[idx + 1:] if c.strip()), "")
            if following.startswith(CONTINUATION_START):
                continue
            findings.append(Finding(
                rule="semi", severity="info", line=idx + 1, column=len(body) + 1,
                message="Missing semicolon", file=filepath, category="lint", tool="fixguard-builtin",
            ))
    return findings


# ---------------------------------------------------------------------------
# Infrastructure files: Dockerfiles and docker-compose
# ---------------------------------------------------------------------------

DOCKER_SECRET_NAME = re.compile(r"(?i)(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)")


def _is_dockerfile(name: str) -> bool:
    lower = name.lower()
    return lower == "dockerfile" or lower.startswith("dockerfile.") or lower.endswith(".dockerfile")


def _is_compose_file(name: str) -> bool:
    lower = name.lower()
    return lower.endswith((".yml", ".yaml")) and (lower.startswith("docker-compose") or lower.startswith("compose."))


def _infra_finding(rule, severity, line, message, filepath, cwe="", owasp="", category="security") -> Finding:
    return Finding(rule=rule, severity=severity, line=line, column=1, message=message, file=filepath,
                   category=category, cwe=cwe, owasp=owasp, tool="fixguard-infra")


def check_dockerfile(filepath: str) -> list[Finding]:
    lines = read_lines(filepath)
    if lines is None:
        return []
    findings: list[Finding] = []
    stages: set[str] = set()
    last_from = 0
    last_user: tuple[int, str] | None = None

    # Join "\"-continued lines but keep the first line number
    logical: list[tuple[int, str]] = []
    buffer, start = "", 0
    for num, raw in enumerate(lines, 1):
        text = raw.rstrip("\r\n")
        if not buffer:
            start = num
        if text.rstrip().endswith("\\"):
            buffer += text.rstrip()[:-1] + " "
            continue
        logical.append((start, buffer + text))
        buffer = ""
    if buffer:
        logical.append((start, buffer))

    for num, text in logical:
        stripped = text.strip()
        if not stripped or stripped.startswith("#") or "fixguard-ignore" in stripped:
            continue
        instruction = stripped.split(None, 1)[0].upper()
        args = stripped[len(instruction):].strip()

        if instruction == "FROM":
            last_from, last_user = num, None
            parts = [p for p in args.split() if not p.startswith("--")]
            image = parts[0] if parts else ""
            if len(parts) >= 3 and parts[1].lower() == "as":
                stages.add(parts[2].lower())
            if image.lower() in stages or image == "scratch" or "$" in image or "@sha256:" in image:
                continue
            tag = image.rsplit(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else ""
            if not tag or tag == "latest":
                findings.append(_infra_finding(
                    "docker-unpinned-image", "warning", num,
                    f"Base image '{image}' is not pinned to a version (builds are not reproducible)",
                    filepath, "CWE-1357", "A06:2021"))
        elif instruction == "USER":
            last_user = (num, args.split(":")[0].strip())
        elif instruction in ("ENV", "ARG"):
            for key, value in re.findall(r"([A-Za-z_][\w]*)\s*[= ]\s*(\"[^\"]*\"|'[^']*'|\S+)?", args):
                value = (value or "").strip("\"'")
                if DOCKER_SECRET_NAME.search(key) and value and not value.startswith("$") \
                        and not PLACEHOLDER_RE.search(value):
                    findings.append(_infra_finding(
                        "docker-secret-in-env", "critical", num,
                        f"Secret '{key}' is baked into the image with {instruction} (visible in image history)",
                        filepath, "CWE-798", "A07:2021"))
                    break
        elif instruction == "RUN":
            if re.search(r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", args):
                findings.append(_infra_finding(
                    "docker-curl-pipe-shell", "error", num,
                    "Downloaded script is piped straight into a shell without verification",
                    filepath, "CWE-494", "A08:2021"))
        elif instruction == "ADD" and re.search(r"https?://", args):
            findings.append(_infra_finding(
                "docker-add-remote-url", "info", num,
                "ADD with a remote URL skips checksum verification; prefer COPY or a verified download",
                filepath, "CWE-494", "A08:2021"))

    if last_from and (last_user is None or last_user[1] in ("root", "0")):
        line = last_user[0] if last_user else last_from
        findings.append(_infra_finding(
            "docker-runs-as-root", "warning", line,
            "Container runs as root; add a non-root USER to the final stage",
            filepath, "CWE-250", "A05:2021"))
    return findings


def check_compose_file(filepath: str) -> list[Finding]:
    lines = read_lines(filepath)
    if lines is None:
        return []
    findings: list[Finding] = []
    for num, raw in enumerate(lines, 1):
        text = raw.split("#", 1)[0]
        if re.search(r"^\s*privileged\s*:\s*true\b", text, re.I):
            findings.append(_infra_finding(
                "compose-privileged", "error", num,
                "Container runs in privileged mode (full access to the host)", filepath, "CWE-250", "A05:2021"))
        if re.search(r"/var/run/docker\.sock", text):
            findings.append(_infra_finding(
                "compose-docker-socket", "error", num,
                "Docker socket mounted into a container (gives control of the host)", filepath, "CWE-250", "A05:2021"))
    return findings


K8S_WORKLOAD_KINDS = {
    "pod", "deployment", "statefulset", "daemonset", "replicaset", "job", "cronjob", "replicationcontroller",
}
K8S_LINE_RULES = [
    (re.compile(r"^\s*privileged\s*:\s*true\b", re.I), "k8s-privileged", "error",
     "Container runs privileged (full access to the node)", "CWE-250"),
    (re.compile(r"^\s*allowPrivilegeEscalation\s*:\s*true\b", re.I), "k8s-privilege-escalation", "warning",
     "allowPrivilegeEscalation is enabled", "CWE-250"),
    (re.compile(r"^\s*(runAsUser\s*:\s*0\s*$|runAsNonRoot\s*:\s*false\b)", re.I), "k8s-runs-as-root", "warning",
     "Container is configured to run as root", "CWE-250"),
    (re.compile(r"^\s*host(Network|PID|IPC)\s*:\s*true\b"), "k8s-host-namespace", "error",
     "Pod shares the node's network/PID/IPC namespace", "CWE-668"),
    (re.compile(r"^\s*hostPath\s*:"), "k8s-hostpath-volume", "warning",
     "hostPath volume exposes the node's filesystem to the pod", "CWE-668"),
    (re.compile(r"^\s*-?\s*add\s*:\s*\[?.*\b(SYS_ADMIN|NET_ADMIN|ALL)\b"), "k8s-dangerous-capability", "error",
     "Dangerous Linux capability added", "CWE-250"),
]


def _strip_yaml_comment(line: str) -> str:
    return re.sub(r"\s+#.*$", "", line) if not line.lstrip().startswith("#") else ""


def check_kubernetes_file(filepath: str) -> list[Finding]:
    """Line-based checks for Kubernetes manifests (and Helm templates)."""
    lines = read_lines(filepath)
    if lines is None:
        return []
    findings: list[Finding] = []
    # Split into YAML documents
    documents: list[list[tuple[int, str]]] = [[]]
    for num, raw in enumerate(lines, 1):
        if raw.strip() == "---":
            documents.append([])
        else:
            documents[-1].append((num, raw.rstrip("\r\n")))

    for doc in documents:
        text = "\n".join(line for _, line in doc)
        kind_match = re.search(r"^kind\s*:\s*(\w+)", text, re.M)
        if not kind_match or not re.search(r"^apiVersion\s*:", text, re.M):
            continue
        kind = kind_match.group(1).lower()
        has_resources = False
        for num, raw in doc:
            line = _strip_yaml_comment(raw)
            if not line.strip() or "fixguard-ignore" in raw:
                continue
            if re.match(r"^\s*resources\s*:", line):
                has_resources = True
            for regex, rule, severity, message, cwe in K8S_LINE_RULES:
                if regex.search(line):
                    findings.append(_infra_finding(rule, severity, num, message, filepath, cwe, "A05:2021"))
            image = re.match(r"^\s*-?\s*image\s*:\s*[\"']?([^\s\"']+)", line)
            if image:
                ref = image.group(1)
                name = ref.rsplit("/", 1)[-1]
                if "@sha256:" not in ref and "{{" not in ref and (":" not in name or name.endswith(":latest")):
                    findings.append(_infra_finding(
                        "k8s-unpinned-image", "warning", num,
                        f"Image '{ref}' is not pinned to a version", filepath, "CWE-1357", "A06:2021"))
        if kind in K8S_WORKLOAD_KINDS and not has_resources:
            first = doc[0][0] if doc else 1
            kind_line = next((n for n, l in doc if re.match(r"^kind\s*:", l)), first)
            findings.append(_infra_finding(
                "k8s-no-resource-limits", "info", kind_line,
                f"{kind_match.group(1)} sets no CPU/memory resources (one pod can starve the node)",
                filepath, "CWE-770", "A05:2021"))
    return findings


TF_RULES = [
    (re.compile(r"^\s*acl\s*=\s*\"public-read(-write)?\""), "tf-public-bucket", "error",
     "Storage bucket is publicly readable", "CWE-200", "A01:2021"),
    (re.compile(r"^\s*(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false\b"),
     "tf-public-access-block-disabled", "warning", "Public access block is turned off", "CWE-200", "A01:2021"),
    (re.compile(r"^\s*publicly_accessible\s*=\s*true\b"), "tf-public-database", "error",
     "Database is reachable from the internet", "CWE-668", "A05:2021"),
    (re.compile(r"^\s*(storage_)?encrypted\s*=\s*false\b"), "tf-unencrypted-storage", "warning",
     "Storage encryption is disabled", "CWE-311", "A02:2021"),
    (re.compile(r"^\s*enable_logging\s*=\s*false\b|^\s*logging\s*=\s*false\b"), "tf-logging-disabled", "info",
     "Logging is disabled", "CWE-778", "A09:2021"),
]
SENSITIVE_PORTS = {"22": "SSH", "3389": "RDP", "3306": "MySQL", "5432": "PostgreSQL", "6379": "Redis", "27017": "MongoDB"}


def _top_level_blocks(lines: list[str]) -> list[tuple[int, int]]:
    """(first_line, last_line) of each top-level `resource {...}` style block, 1-based."""
    blocks: list[tuple[int, int]] = []
    depth, start = 0, 0
    for num, raw in enumerate(lines, 1):
        code = re.sub(r"\s*(#|//).*$", "", raw)
        code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code)
        for ch in code:
            if ch == "{":
                if depth == 0:
                    start = num
                depth += 1
            elif ch == "}" and depth > 0:
                depth -= 1
                if depth == 0:
                    blocks.append((start, num))
    return blocks


def check_terraform_file(filepath: str) -> list[Finding]:
    lines = read_lines(filepath)
    if lines is None:
        return []
    findings: list[Finding] = []
    blocks = _top_level_blocks(lines)
    stack: list[str] = []  # headers of the enclosing blocks
    block_start: list[int] = []
    for num, raw in enumerate(lines, 1):
        line = re.sub(r"\s*(#|//).*$", "", raw.rstrip("\r\n"))
        if "fixguard-ignore" in raw:
            line = ""
        stripped = line.strip()
        for regex, rule, severity, message, cwe, owasp in TF_RULES:
            if regex.search(line):
                findings.append(_infra_finding(rule, severity, num, message, filepath, cwe, owasp))
        if re.search(r"(\"0\.0\.0\.0/0\"|\"::/0\")", line):
            resource = next(("".join(lines[a - 1:b]) for a, b in blocks if a <= num <= b), "")
            # Nested `ingress { ... }` blocks, or a standalone rule resource with type = "ingress"
            is_ingress = any(h.startswith("ingress") for h in stack) or \
                bool(re.search(r"\btype\s*=\s*\"ingress\"", resource)) or \
                ("ingress" in resource.split("{", 1)[0] and "egress" not in " ".join(stack))
            if is_ingress:
                inner = "".join(lines[block_start[-1] - 1:num + 5]) if block_start else resource
                port = next((p for p in SENSITIVE_PORTS
                             if re.search(rf"\b(from_port|to_port|port)\s*=\s*{p}\b", inner)), None)
                where = f"on {SENSITIVE_PORTS[port]} (port {port})" if port else "(0.0.0.0/0)"
                findings.append(_infra_finding(
                    "tf-open-ingress", "error" if port else "warning", num,
                    f"Ingress open to the whole internet {where}", filepath, "CWE-284", "A01:2021"))
        code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', line)
        for _ in range(code.count("{")):
            stack.append(stripped.lower())
            block_start.append(num)
        for _ in range(code.count("}")):
            if stack:
                stack.pop()
                block_start.pop()
    return findings


def _looks_like_kubernetes(filepath: str) -> bool:
    lines = read_lines(filepath) or []
    head = "".join(lines[:200])
    return bool(re.search(r"^apiVersion\s*:", head, re.M) and re.search(r"^kind\s*:", head, re.M))


def run_infra_checks(path: str, ignore: list | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for filepath in iter_files(path, (), ignore or []):
        name = os.path.basename(filepath)
        if _is_dockerfile(name):
            findings.extend(check_dockerfile(filepath))
        elif _is_compose_file(name):
            findings.extend(check_compose_file(filepath))
        elif name.endswith(".tf"):
            findings.extend(check_terraform_file(filepath))
        elif name.endswith((".yaml", ".yml")) and _looks_like_kubernetes(filepath):
            findings.extend(check_kubernetes_file(filepath))
    return findings


# ---------------------------------------------------------------------------
# Go: `go vet` when Go is installed, built-in security rules always
# ---------------------------------------------------------------------------

GO_SECURITY_RULES = [
    ("go-sql-injection", r"\.(Query|QueryRow|Exec)(Context)?\s*\(.*(\"\s*\+|fmt\.Sprintf\()", "critical",
     "SQL query built with string concatenation or Sprintf", "security", "CWE-89", "A03:2021"),
    ("go-tls-insecure", r"InsecureSkipVerify\s*:\s*true", "error",
     "TLS certificate verification is disabled", "security", "CWE-295", "A02:2021"),
    ("go-command-injection", r"exec\.Command(Context)?\s*\((ctx,\s*)?\"(sh|bash)\"\s*,\s*\"-c\"", "warning",
     "Command run through a shell (injection risk if any part is user input)", "security", "CWE-78", "A03:2021"),
    ("go-weak-hash", r"\b(md5|sha1)\.(New|Sum)\s*\(", "info",
     "Weak hash function (fine for checksums, not for passwords)", "security", "CWE-327", "A02:2021"),
    ("go-http-no-timeouts", r"\bhttp\.ListenAndServe(TLS)?\s*\(", "info",
     "http.ListenAndServe has no timeouts; use an http.Server with ReadTimeout/WriteTimeout", "security", "CWE-400", "A05:2021"),
]

GO_VET_LINE = re.compile(r"^(?:vet: )?(.+?\.go):(\d+):(\d+): (.+)$")


def _go_modules(path: str, ignore: list) -> list[str]:
    if os.path.isfile(path):
        path = os.path.dirname(path) or "."
    modules = sorted({os.path.dirname(p) for p in iter_files(path, ("go.mod",), ignore) if os.path.basename(p) == "go.mod"})
    return modules


def run_go_vet(path: str, ignore: list | None = None) -> tuple[list[Finding], bool]:
    """`go vet ./...` in every module under ``path``. Never downloads modules."""
    if not tool_available("go"):
        return [], False
    findings: list[Finding] = []
    env = {**os.environ, "GOPROXY": "off", "GOFLAGS": "-mod=mod", "GOTOOLCHAIN": "local"}
    for module in _go_modules(path, ignore or []):
        try:
            result = subprocess.run(["go", "vet", "./..."], cwd=module, capture_output=True, text=True,
                                    timeout=TOOL_TIMEOUT, env=env)
        except (OSError, subprocess.SubprocessError):
            continue
        for line in (result.stderr + result.stdout).splitlines():
            match = GO_VET_LINE.match(line.strip())
            if not match:
                continue
            file = os.path.normpath(os.path.join(module, match.group(1)))
            findings.append(Finding(
                rule="go-vet", severity="warning", line=int(match.group(2)), column=int(match.group(3)),
                message=match.group(4), file=file, category="lint", tool="go-vet",
            ))
    return findings, True


# ---------------------------------------------------------------------------
# Shell scripts: ShellCheck when installed, built-in rules otherwise
# ---------------------------------------------------------------------------

SHELL_LINT_RULES = [
    ("sh-rm-unguarded-var", r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*\s+[\"']?\$\{?\w+\}?(?![\w:?])", "error",
     "rm -r on a variable that may be empty (use \"${VAR:?}\")", "lint", "", ""),
    ("sh-unquoted-var-test", r"\[\s+\$\w+\s+(=|==|!=|-eq|-ne)\s", "warning",
     "Unquoted variable in a test breaks when it is empty or has spaces", "lint", "", ""),
    ("sh-backticks", r"`[^`]+`", "info",
     "Use $(...) instead of backticks", "lint", "", ""),
]

SHELL_RULES_NOT_IN_SHELLCHECK = {"sh-rm-unguarded-var"}

SHELL_SECURITY_RULES = [
    ("sh-curl-pipe-shell", r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", "error",
     "Downloaded script is piped straight into a shell without verification", "security", "CWE-494", "A08:2021"),
    ("sh-eval", r"(^\s*|[;&|]\s*)eval\s", "warning",  # fixguard-ignore
     "eval runs its argument as code", "security", "CWE-95", "A03:2021"),
    ("sh-world-writable", r"\bchmod\s+(-R\s+)?(0?777|a\+w|o\+w)\b", "warning",
     "File made writable by every user", "security", "CWE-732", "A01:2021"),
    ("sh-tls-insecure", r"\bcurl\b.*\s(-k|--insecure)\b|\bwget\b.*--no-check-certificate", "error",
     "TLS certificate verification is disabled", "security", "CWE-295", "A02:2021"),
]


def run_shell_strict_mode_check(path: str, ignore: list) -> list[Finding]:
    """Scripts without `set -e` keep running after a failed command."""
    findings: list[Finding] = []
    for filepath in iter_files(path, SHELL_EXTENSIONS, ignore):
        lines = read_lines(filepath) or []
        code = [ln for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]
        if len(code) < 3:
            continue
        # Any `set -...` line means the author chose their options (e.g. `set -uo pipefail`
        # in a script that has to inspect exit codes itself)
        if not any(re.match(r"^\s*set\s+[-+][a-zA-Z]|^\s*set\s+-o\s+\w", ln) for ln in lines):
            findings.append(Finding(
                rule="sh-no-errexit", severity="info", line=1, column=1,
                message="Script continues after errors; add 'set -euo pipefail' near the top",
                file=filepath, category="lint", tool="fixguard-builtin",
            ))
    return findings


SHELLCHECK_SEVERITY = {"error": "error", "warning": "warning", "info": "info", "style": "info"}


def run_shellcheck(path: str, ignore: list | None = None) -> tuple[list[Finding], bool]:
    if not tool_available("shellcheck"):
        return [], False
    files = list(iter_files(path, SHELL_EXTENSIONS, ignore or []))
    findings: list[Finding] = []
    for start in range(0, len(files), 200):
        batch = files[start:start + 200]
        try:
            result = subprocess.run(["shellcheck", "-f", "json", *batch], capture_output=True, text=True, timeout=TOOL_TIMEOUT)
            items = json.loads(result.stdout or "[]")
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            return [], False
        for item in items:
            findings.append(Finding(
                rule=f"SC{item.get('code')}", severity=SHELLCHECK_SEVERITY.get(item.get("level"), "warning"),
                line=int(item.get("line", 1)), column=int(item.get("column", 1)),
                message=item.get("message", ""), file=item.get("file", ""), category="lint", tool="shellcheck",
            ))
    return findings, True


# ---------------------------------------------------------------------------
# Python dependencies: pip-audit when installed
# ---------------------------------------------------------------------------

PINNED_REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*==\s*([A-Za-z0-9.+!_-]+)\s*(;.*)?(#.*)?$")


def _requirement_files(path: str, ignore: list) -> list[str]:
    base = path if os.path.isdir(path) else (os.path.dirname(path) or ".")
    return [p for p in iter_files(base, (".txt",), ignore) if re.match(r"requirements.*\.txt$", os.path.basename(p))]


def run_pip_audit(path: str, ignore: list | None = None) -> list[Finding]:
    """Known vulnerabilities in pinned requirements (name==version) via pip-audit.

    Only pinned lines are audited, with --no-deps --disable-pip, so nothing is
    installed or resolved; pip-audit looks the versions up in the PyPI
    vulnerability database.
    """
    if not tool_available("pip-audit"):
        return []
    import tempfile
    findings: list[Finding] = []
    for req_file in _requirement_files(path, ignore or []):
        pinned: dict[str, tuple[int, str]] = {}
        for num, line in enumerate(read_lines(req_file) or [], 1):
            match = PINNED_REQUIREMENT.match(line.strip())
            if match:
                pinned[match.group(1).lower().replace("_", "-")] = (num, f"{match.group(1)}=={match.group(3)}")
        if not pinned:
            continue
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
            handle.write("\n".join(spec for _, spec in pinned.values()) + "\n")
            temp = handle.name
        try:
            result = subprocess.run(
                ["pip-audit", "-r", temp, "--no-deps", "--disable-pip", "--progress-spinner", "off", "-f", "json"],
                capture_output=True, text=True, timeout=TOOL_TIMEOUT,
            )
            data = json.loads(result.stdout or "{}")
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            continue
        finally:
            os.unlink(temp)
        dependencies = data.get("dependencies", []) if isinstance(data, dict) else data
        for dep in dependencies:
            vulns = dep.get("vulns") or []
            if not vulns:
                continue
            name = str(dep.get("name", "")).lower().replace("_", "-")
            line = pinned.get(name, (1, ""))[0]
            ids = []
            for v in vulns:
                aliases = [a for a in v.get("aliases", []) if a.startswith("CVE-")]
                ids.append(aliases[0] if aliases else v.get("id", "?"))
            fixes = sorted({fv for v in vulns for fv in v.get("fix_versions", [])})
            message = f"{dep.get('name')} {dep.get('version')} has {len(vulns)} known vulnerabilit{'y' if len(vulns) == 1 else 'ies'}: " + \
                ", ".join(ids[:3]) + (" …" if len(ids) > 3 else "")
            if fixes:
                message += f" (fixed in {fixes[0]})"
            findings.append(Finding(
                rule="pip-audit", severity="error", line=line, column=1, message=message, file=req_file,
                category="dependency", cwe="CWE-1395", owasp="A06:2021", tool="pip-audit",
            ))
    return findings


# ---------------------------------------------------------------------------
# Semgrep (many languages) and OSV-Scanner (dependencies of every ecosystem).
# Both are optional; a failure is raised so the scan shows it as a warning.
# ---------------------------------------------------------------------------

SEMGREP_LOCAL_CONFIGS = (".semgrep.yml", ".semgrep.yaml", ".semgrep")
SEMGREP_DEFAULT_CONFIG = "p/default"
SEMGREP_SEVERITY = {
    "CRITICAL": "critical", "ERROR": "error", "HIGH": "error",
    "WARNING": "warning", "MEDIUM": "warning", "INFO": "info", "LOW": "info",
}
CWE_ID_RE = re.compile(r"CWE-\d+")
OWASP_ID_RE = re.compile(r"A\d{2}:\d{4}")


def semgrep_configs(path: str, configured: list) -> list[str]:
    """The rule sets to run: the configured ones, else the project's own
    .semgrep.yml / .semgrep/, else Semgrep's free default registry rules."""
    base = _workdir(path)
    if configured:
        resolved = []
        for cfg in configured:
            local = os.path.join(base, cfg)
            resolved.append(local if not cfg.startswith(("p/", "r/", "http://", "https://")) and os.path.exists(local) else cfg)
        return resolved
    local = [os.path.join(base, c) for c in SEMGREP_LOCAL_CONFIGS if os.path.exists(os.path.join(base, c))]
    return local[:1] or [SEMGREP_DEFAULT_CONFIG]


def _first_match(value, pattern: re.Pattern) -> str:
    items = value if isinstance(value, list) else [value] if value else []
    found = [m.group(0) for item in items for m in [pattern.search(str(item))] if m]
    # OWASP: use the 2021 list like the rest of FixGuard, else the newest one given
    preferred = [x for x in found if x.endswith(":2021")] or sorted(found, key=lambda x: x[-4:], reverse=True)
    return preferred[0] if preferred else ""


def _semgrep_rule_id(check_id: str) -> str:
    """Registry ids repeat the rule name: a.b.eval-detected.eval-detected -> a.b.eval-detected"""
    parts = check_id.split(".")
    return ".".join(parts[:-1]) if len(parts) > 1 and parts[-1] == parts[-2] else check_id


def _short_message(message: str, limit: int = 200) -> str:
    """First sentence of a long Semgrep explanation."""
    message = " ".join(message.split())
    if len(message) <= limit:
        return message
    end = message.find(". ", 40)
    return message[:end + 1] if 0 < end < limit else message[:limit - 1].rstrip() + "…"


CONFIDENCE_LEVELS = {"low": 0, "medium": 1, "high": 2}


def parse_semgrep_output(data: dict, base: str, ignore: list, min_confidence: str = "low") -> list[Finding]:
    """Normalise Semgrep results. Rules labelled with a confidence below
    ``min_confidence`` are dropped; unlabelled rules (e.g. a project's own) are kept."""
    threshold = CONFIDENCE_LEVELS.get(min_confidence.lower(), 1)
    findings: list[Finding] = []
    for item in data.get("results", []):
        extra = item.get("extra") or {}
        metadata = extra.get("metadata") or {}
        confidence = CONFIDENCE_LEVELS.get(str(metadata.get("confidence", "")).lower())
        if confidence is not None and confidence < threshold:
            continue
        filepath = os.path.abspath(os.path.join(base, item.get("path", "")))
        if is_ignored(filepath, base, ignore):
            continue
        start = item.get("start") or {}
        message = _short_message(str(extra.get("message", "")))
        category = "security" if str(metadata.get("category", "")).lower() == "security" or metadata.get("cwe") else "lint"
        findings.append(Finding(
            rule=_semgrep_rule_id(item.get("check_id", "semgrep")),
            severity=SEMGREP_SEVERITY.get(str(extra.get("severity", "")).upper(), "warning"),
            line=int(start.get("line") or 1), column=int(start.get("col") or 1),
            message=message or item.get("check_id", ""), file=filepath, category=category,
            cwe=_first_match(metadata.get("cwe"), CWE_ID_RE),
            owasp=_first_match(metadata.get("owasp"), OWASP_ID_RE),
            tool="semgrep",
        ))
    # Rule sets often flag one problem with several rules: keep the most severe
    # finding per file, line and CWE
    order = ["info", "warning", "error", "critical"]
    best: dict = {}
    for f in findings:
        key = (f.file, f.line, f.cwe or f.rule)
        if key not in best or order.index(f.severity) > order.index(best[key].severity):
            best[key] = f
    return [f for f in findings if best[(f.file, f.line, f.cwe or f.rule)] is f]


def run_semgrep(path: str, ignore: list | None = None, configs: list | None = None,
                min_confidence: str = "medium") -> list[Finding]:
    """Run Semgrep (only if installed). Metrics are always off."""
    if not tool_available("semgrep"):
        return []
    ignore = ignore or []
    base = _workdir(path)
    cmd = ["semgrep", "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check", "--timeout", "30"]
    for cfg in semgrep_configs(path, configs or []):
        cmd += ["--config", cfg]
    for pattern in sorted(DEFAULT_EXCLUDED_DIRS) + [p for p in ignore if p.strip()]:
        cmd += ["--exclude", pattern]
    cmd.append(os.path.abspath(path))
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, cwd=base, timeout=TOOL_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"timed out after {TOOL_TIMEOUT}s")
    except OSError as exc:
        raise RuntimeError(f"could not start: {exc}")
    try:
        data = json.loads(result.stdout or "")
    except json.JSONDecodeError:
        detail = (result.stderr or result.stdout or "").strip().splitlines()
        raise RuntimeError(f"exit {result.returncode}: {detail[-1] if detail else 'no output'}")
    errors = [e for e in data.get("errors", []) if str(e.get("level", "error")).lower() == "error"]
    if result.returncode not in (0, 1) and not data.get("results"):
        first = errors[0] if errors else {}
        raise RuntimeError(f"{first.get('message') or first.get('type') or f'exit {result.returncode}'}"
                           .splitlines()[0][:300])
    return parse_semgrep_output(data, base, ignore, min_confidence)


OSV_SEVERITY_WORDS = {"CRITICAL": "critical", "HIGH": "error", "MODERATE": "warning", "MEDIUM": "warning", "LOW": "info"}


def _cvss_severity(score: str) -> str:
    try:
        value = float(score)
    except (TypeError, ValueError):
        return ""
    return "critical" if value >= 9 else "error" if value >= 7 else "warning" if value >= 4 else "info"


def _version_key(version: str) -> tuple:
    return tuple(int(n) for n in re.findall(r"\d+", version)[:4])


def _fixed_version(package: dict, vulns: list) -> str:
    """Smallest version that fixes every listed vulnerability, when the data says so."""
    name, current = package.get("name", ""), package.get("version", "")
    needed = []
    for vuln in vulns:
        fixes = [event["fixed"] for affected in vuln.get("affected", [])
                 if (affected.get("package") or {}).get("name") in (name, None)
                 for rng in affected.get("ranges", []) if rng.get("type") != "GIT"  # GIT ranges hold commit hashes
                 for event in rng.get("events", []) if event.get("fixed")]
        # Several ranges (e.g. 1.x and 2.x branches): use the one for the installed major version
        same_major = [f for f in fixes if _version_key(f)[:1] == _version_key(current)[:1]]
        candidates = [f for f in (same_major or fixes) if _version_key(f) > _version_key(current)]
        if not candidates:
            return ""
        needed.append(min(candidates, key=_version_key))
    return max(needed, key=_version_key) if needed else ""


def _package_line(lockfile: str, name: str, version: str) -> int:
    """Line where the package appears in its lockfile / manifest; 0 if it is not
    listed there (an indirect dependency OSV-Scanner resolved itself)."""
    lines = read_lines(lockfile) or []
    # Maven packages are "group:artifact", but pom.xml / gradle files often split them
    names = [name] + ([name.rsplit(":", 1)[1]] if ":" in name else [])
    for candidate in names:
        token = re.compile(r"(^|[^\w.-])" + re.escape(candidate) + r"($|[^\w.-])", re.IGNORECASE)
        first = 0
        for num, line in enumerate(lines, 1):
            if token.search(line):
                nearby = " ".join(lines[num - 1:num + 2])
                if version and version in nearby:
                    return num
                first = first or num
        if first:
            return first
    return 0


def parse_osv_output(data: dict, base: str, ignore: list) -> list[Finding]:
    findings: list[Finding] = []
    for result in data.get("results") or []:
        source = os.path.abspath(os.path.join(base, (result.get("source") or {}).get("path", "")))
        rel_parts = os.path.relpath(source, base).replace(os.sep, "/").split("/")
        if any(part in DEFAULT_EXCLUDED_DIRS for part in rel_parts[:-1]) or is_ignored(source, base, ignore):
            continue
        for pkg in result.get("packages") or []:
            package = pkg.get("package") or {}
            vulns = pkg.get("vulnerabilities") or []
            if not vulns:
                continue
            ids = []
            for vuln in vulns:
                cves = [a for a in vuln.get("aliases") or [] if a.startswith("CVE-")]
                ids.append(cves[0] if cves else vuln.get("id", "?"))
            ids = list(dict.fromkeys(ids))
            severities = [_cvss_severity(g.get("max_severity")) for g in pkg.get("groups") or []]
            severities += [OSV_SEVERITY_WORDS.get(str((v.get("database_specific") or {}).get("severity", "")).upper(), "")
                           for v in vulns]
            known = [s for s in severities if s]
            severity = max(known, key=lambda s: ["info", "warning", "error", "critical"].index(s)) if known else "error"
            name, version = package.get("name", "?"), package.get("version", "")
            line = _package_line(source, name, version)
            message = (f"{name} {version} ({package.get('ecosystem', '?')}{'' if line else ', indirect dependency'}) has {len(ids)} known "
                       f"vulnerabilit{'y' if len(ids) == 1 else 'ies'}: " + ", ".join(ids[:3]) + (" …" if len(ids) > 3 else ""))
            summary = next((v.get("summary") for v in vulns if v.get("summary")), "")
            if summary and len(ids) == 1:
                message += f" - {summary}"
            fixed = _fixed_version(package, vulns)
            if fixed:
                message += f" (upgrade to {fixed} or later)"
            findings.append(Finding(
                # One rule id per package (like npm audit), so packages that share a line stay separate
                rule=f"osv-{re.sub(r'[^A-Za-z0-9@/._-]', '-', name)}", severity=severity, line=line or 1, column=1,
                message=message, file=source, category="dependency", cwe="CWE-1395", owasp="A06:2021",
                tool="osv-scanner",
            ))
    return findings


def run_osv_scanner(path: str, ignore: list | None = None) -> list[Finding]:
    """Check every lockfile / manifest OSV-Scanner understands (npm, PyPI, Go,
    crates.io, Maven, RubyGems, Packagist, ...) against the OSV database."""
    if not tool_available("osv-scanner"):
        return []
    base = _workdir(path)
    cmd = ["osv-scanner", "--format", "json", "--recursive", os.path.abspath(path)]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, cwd=base, timeout=TOOL_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"timed out after {TOOL_TIMEOUT}s")
    except OSError as exc:
        raise RuntimeError(f"could not start: {exc}")
    # 0 = nothing found, 1 = vulnerabilities found, 128 = no lockfiles found
    if result.returncode == 128:
        return []
    try:
        data = json.loads(result.stdout or "")
    except json.JSONDecodeError:
        detail = (result.stderr or "").strip().splitlines()
        raise RuntimeError(f"exit {result.returncode}: {detail[-1] if detail else 'no output'}")
    if result.returncode not in (0, 1):
        detail = (result.stderr or "").strip().splitlines()
        raise RuntimeError(f"exit {result.returncode}: {detail[-1] if detail else 'see its output'}")
    return parse_osv_output(data, base, ignore or [])
