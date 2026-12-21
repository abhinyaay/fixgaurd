"""
Security Hardening Module

Analyzes and hardens application security following OWASP best practices.

Security Checks:
1. Rate limiting on public endpoints
2. Strict input validation & sanitization
3. Secure API key & secret handling

Rules:
- Follow OWASP best practices
- Preserve existing functionality
- Add clear comments to security changes
- Never weaken auth logic
- If behavior impact unclear → do not auto-apply
"""

from __future__ import annotations

import os
import re
import sys
from dataclasses import asdict, dataclass

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import env_var_name, iter_files, make_unified_diff, read_lines, sha256_text  # noqa: E402

CODE_EXTENSIONS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".html", ".jinja", ".j2")


@dataclass
class SecurityFinding:
    """Security-specific finding"""
    rule: str
    severity: str
    line: int
    column: int
    message: str
    file: str
    category: str
    cwe: str
    owasp: str
    recommendation: str
    can_auto_fix: bool


@dataclass
class SecurityPatch:
    """Security hardening patch"""
    file: str
    diff: str
    confidence: float
    description: str
    owasp_category: str
    breaking_change: bool


# OWASP Top 10 2021 Categories
OWASP_CATEGORIES = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable Components",
    "A07": "Auth Failures",
    "A08": "Data Integrity Failures",
    "A09": "Logging Failures",
    "A10": "SSRF",
}


def analyze(file: str, ignore: list | None = None) -> list[dict]:
    """
    Analyze a file/directory for security hardening opportunities

    Returns list of findings with recommendations
    """
    findings = []

    for filepath in iter_files(file, CODE_EXTENSIONS, ignore):
        findings.extend(check_rate_limiting(filepath))
        findings.extend(check_input_validation(filepath))
        findings.extend(check_secret_handling(filepath))
        findings.extend(check_sql_injection(filepath))
        findings.extend(check_xss_vulnerabilities(filepath))

    return [asdict(f) for f in findings]


def generate_fixes(findings: list[dict]) -> list[dict]:
    """
    Generate security hardening patches for findings

    Only generates patches for findings where auto-fix is safe
    """
    patches = []

    for finding in findings:
        if not finding.get("can_auto_fix", False):
            continue

        patch = generate_security_patch(finding)
        if patch:
            patches.append(patch)

    return patches


def check_rate_limiting(file: str) -> list[SecurityFinding]:
    """Check for rate limiting on public endpoints"""
    findings = []

    raw_lines = read_lines(file)
    if raw_lines is None:
        return findings
    content = "".join(raw_lines)
    lines = content.split('\n')

    # Patterns for route definitions
    route_patterns = [
        # Express.js
        (r'(app|router)\.(get|post|put|patch|delete)\s*\(\s*["\']([^"\']+)["\']', 'express'),
        # FastAPI
        (r'@app\.(get|post|put|patch|delete)\s*\(\s*["\']([^"\']+)["\']', 'fastapi'),
        # Flask
        (r'@app\.route\s*\(\s*["\']([^"\']+)["\']', 'flask'),
    ]

    # Check if rate limiting middleware is present
    has_rate_limiting = any([
        'rateLimit' in content,
        'express-rate-limit' in content,
        'slowapi' in content,
        'flask_limiter' in content,
        '@limiter' in content,
    ])

    if not has_rate_limiting:
        # Find routes that need rate limiting
        for line_num, line in enumerate(lines, 1):
            for pattern, framework in route_patterns:
                if re.search(pattern, line):
                    findings.append(SecurityFinding(
                        rule="missing-rate-limiting",
                        severity="info",
                        line=line_num,
                        column=0,
                        message="Public endpoint without rate limiting",
                        file=file,
                        category="security-hardening",
                        cwe="CWE-770",
                        owasp="A05:2021",
                        recommendation=f"Add rate limiting middleware for {framework}",
                        can_auto_fix=False  # Requires middleware setup
                    ))

    return findings


def check_input_validation(file: str) -> list[SecurityFinding]:
    """Check for input validation on user inputs"""
    findings = []

    raw_lines = read_lines(file)
    if raw_lines is None:
        return findings
    content = "".join(raw_lines)
    lines = content.split('\n')

    # Patterns for unvalidated inputs
    input_patterns = [
        # Direct use of request body/params
        (r'req\.body\[', "Request body accessed without validation"),
        (r'req\.query\[', "Query parameter accessed without validation"),
        (r'req\.params\[', "Route parameter accessed without validation"),
        (r'request\.json\(\)', "Request JSON accessed without validation"),
        # Direct database queries with user input
        (r'\.query\(.*\+.*req\.', "Potential SQL injection via concatenation"),
        (r'\.execute\(.*\+.*req\.', "Potential SQL injection via concatenation"),
    ]

    for line_num, line in enumerate(lines, 1):
        for pattern, message in input_patterns:
            if re.search(pattern, line):
                findings.append(SecurityFinding(
                    rule="missing-input-validation",
                    severity="warning",
                    line=line_num,
                    column=0,
                    message=message,
                    file=file,
                    category="security-hardening",
                    cwe="CWE-20",
                    owasp="A03:2021",
                    recommendation="Add schema validation (e.g., Joi, Zod, Pydantic)",
                    can_auto_fix=False
                ))

    return findings


def check_secret_handling(file: str) -> list[SecurityFinding]:
    """Check for proper secret handling"""
    findings = []

    raw_lines = read_lines(file)
    if raw_lines is None:
        return findings
    content = "".join(raw_lines)
    lines = content.split('\n')

    # Patterns for secret mishandling
    secret_patterns = [
        # Logging secrets
        (r'console\.(log|error|warn|info|debug)\(.*\b(password|secret|token|api_?key)\b',
         "Potential secret logging"),
        (r'(print|logging\.\w+|logger\.\w+)\(.*\b(password|secret|token|api_?key)\b',
         "Potential secret logging"),
        # Returning secrets in responses
        (r'res\.(json|send)\(.*password',
         "Potential secret in response"),
    ]

    for line_num, line in enumerate(lines, 1):
        for pattern, message in secret_patterns:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append(SecurityFinding(
                    rule="insecure-secret-handling",
                    severity="error",
                    line=line_num,
                    column=0,
                    message=message,
                    file=file,
                    category="security-hardening",
                    cwe="CWE-798",
                    owasp="A02:2021",
                    recommendation="Never log or return secrets; redact them first",
                    can_auto_fix=False
                ))

    return findings


def check_sql_injection(file: str) -> list[SecurityFinding]:
    """Check for SQL injection vulnerabilities"""
    findings = []

    raw_lines = read_lines(file)
    if raw_lines is None:
        return findings
    content = "".join(raw_lines)
    lines = content.split('\n')

    # SQL injection patterns
    # Uppercase SQL keywords followed by the clause that makes them a query,
    # so ordinary English strings ("please update " + name) do not match.
    sql = r'(SELECT\b[^"\'`]*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b'
    sql_patterns = [
        (r'["\']' + r'[^"\']*' + sql + r'[^"\']*["\']\s*\+', "String concatenation in SQL query"),
        (r'`[^`]*' + sql + r'[^`]*\$\{', "Template literal interpolation in SQL query"),
        (r'\bf["\'][^"\']*' + sql + r'[^"\']*\{', "f-string interpolation in SQL query"),
        (r'["\'][^"\']*' + sql + r'[^"\']*["\']\s*(%\s*[\w(]|\.format\()', "String formatting in SQL query"),
    ]

    for line_num, line in enumerate(lines, 1):
        for pattern, message in sql_patterns:
            if re.search(pattern, line):
                findings.append(SecurityFinding(
                    rule="sql-injection",
                    severity="critical",
                    line=line_num,
                    column=0,
                    message=message,
                    file=file,
                    category="security-hardening",
                    cwe="CWE-89",
                    owasp="A03:2021",
                    recommendation="Use parameterized queries or ORM",
                    can_auto_fix=False
                ))

    return findings


def check_xss_vulnerabilities(file: str) -> list[SecurityFinding]:
    """Check for XSS vulnerabilities"""
    findings = []

    raw_lines = read_lines(file)
    if raw_lines is None:
        return findings
    content = "".join(raw_lines)
    lines = content.split('\n')

    # XSS patterns
    xss_patterns = [
        (r'innerHTML\s*=', "Direct innerHTML assignment"),  # fixguard-ignore
        (r'dangerouslySetInnerHTML', "React dangerouslySetInnerHTML usage"),  # fixguard-ignore
        (r'document\.write\(', "document.write usage"),  # fixguard-ignore
        (r'\|\s*safe\b', "Jinja/Django safe filter usage"),
    ]

    for line_num, line in enumerate(lines, 1):
        for pattern, message in xss_patterns:
            if re.search(pattern, line):
                findings.append(SecurityFinding(
                    rule="potential-xss",
                    severity="warning",
                    line=line_num,
                    column=0,
                    message=message,
                    file=file,
                    category="security-hardening",
                    cwe="CWE-79",
                    owasp="A03:2021",
                    recommendation="Sanitize user input before rendering",
                    can_auto_fix=False
                ))

    return findings


def generate_security_patch(finding: dict) -> dict | None:
    """Generate a security hardening patch"""
    rule = finding.get("rule", "")
    file = finding.get("file", "")
    line = finding.get("line", 0)

    if rule in ("insecure-secret-handling", "secret-detection"):
        return generate_env_var_patch(file, line)

    return None


def generate_env_var_patch(file: str, line_num: int) -> dict | None:
    """Generate patch to move a hardcoded secret to an environment variable"""
    lines = read_lines(file)
    if lines is None or line_num <= 0 or line_num > len(lines):
        return None

    original_line = lines[line_num - 1]
    match = re.search(r'(\w+)["\']?\]?\s*[:=]\s*(["\'])([A-Za-z0-9_\-]{10,})\2', original_line)
    if not match:
        return None

    var_name = env_var_name(match.group(1))
    literal = match.group(2) + match.group(3) + match.group(2)
    if file.endswith((".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")):
        replacement = f"process.env.{var_name}"
    elif file.endswith(".py"):
        if not any(re.match(r"^\s*import\s+(.*,\s*)?os(\s*,.*)?\s*$", ln) for ln in lines):
            return None  # needs 'import os' first
        replacement = f'os.environ.get("{var_name}")'
    else:
        return None

    updated = list(lines)
    updated[line_num - 1] = original_line.replace(literal, replacement, 1)

    return {
        "file": file,
        "diff": make_unified_diff(lines, updated, file),
        "confidence": 0.7,
        "description": f"Move hardcoded secret to environment variable {var_name}",
        "owasp_category": "A07:2021",
        "breaking_change": True,  # the variable must now be set at runtime
        "originalHash": sha256_text("".join(lines)),
        "newContent": "".join(updated),
    }
