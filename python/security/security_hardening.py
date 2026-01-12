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

import os
import re
import ast
from typing import Any
from dataclasses import dataclass, asdict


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


def analyze(file: str) -> list[dict]:
    """
    Analyze a file/directory for security hardening opportunities
    
    Returns list of findings with recommendations
    """
    findings = []
    
    if os.path.isfile(file):
        files_to_check = [file]
    else:
        files_to_check = []
        for root, _, filenames in os.walk(file):
            for filename in filenames:
                if filename.endswith(('.js', '.ts', '.py')):
                    files_to_check.append(os.path.join(root, filename))
    
    for filepath in files_to_check:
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
            patches.append(asdict(patch))
    
    return patches


def check_rate_limiting(file: str) -> list[SecurityFinding]:
    """Check for rate limiting on public endpoints"""
    findings = []
    
    try:
        with open(file, 'r', encoding='utf-8') as f:
            content = f.read()
            lines = content.split('\n')
    except Exception:
        return findings
    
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
                        severity="warning",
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
    
    try:
        with open(file, 'r', encoding='utf-8') as f:
            content = f.read()
            lines = content.split('\n')
    except Exception:
        return findings
    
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
    
    try:
        with open(file, 'r', encoding='utf-8') as f:
            content = f.read()
            lines = content.split('\n')
    except Exception:
        return findings
    
    # Patterns for secret mishandling
    secret_patterns = [
        # Hardcoded secrets
        (r'(api[_-]?key|secret|password|token)\s*=\s*["\'][a-zA-Z0-9]{10,}["\']', 
         "Hardcoded secret detected"),
        # Logging secrets
        (r'console\.(log|error|warn).*\b(password|secret|token|key)\b',
         "Potential secret logging"),
        (r'print\(.*\b(password|secret|token|key)\b',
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
                    severity="critical",
                    line=line_num,
                    column=0,
                    message=message,
                    file=file,
                    category="security-hardening",
                    cwe="CWE-798",
                    owasp="A02:2021",
                    recommendation="Use environment variables for secrets",
                    can_auto_fix=True if "Hardcoded" in message else False
                ))
    
    return findings


def check_sql_injection(file: str) -> list[SecurityFinding]:
    """Check for SQL injection vulnerabilities"""
    findings = []
    
    try:
        with open(file, 'r', encoding='utf-8') as f:
            content = f.read()
            lines = content.split('\n')
    except Exception:
        return findings
    
    # SQL injection patterns
    sql_patterns = [
        (r'(SELECT|INSERT|UPDATE|DELETE).*\+.*\$\{', "Template literal in SQL query"),
        (r'(SELECT|INSERT|UPDATE|DELETE).*\+.*\+', "String concatenation in SQL query"),
        (r'f".*(?:SELECT|INSERT|UPDATE|DELETE).*\{', "F-string in SQL query"),
        (r'\.format\(.*\).*(?:SELECT|INSERT|UPDATE|DELETE)', "format() in SQL query"),
    ]
    
    for line_num, line in enumerate(lines, 1):
        for pattern, message in sql_patterns:
            if re.search(pattern, line, re.IGNORECASE):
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
    
    try:
        with open(file, 'r', encoding='utf-8') as f:
            content = f.read()
            lines = content.split('\n')
    except Exception:
        return findings
    
    # XSS patterns
    xss_patterns = [
        (r'innerHTML\s*=', "Direct innerHTML assignment"),
        (r'dangerouslySetInnerHTML', "React dangerouslySetInnerHTML usage"),
        (r'document\.write\(', "document.write usage"),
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


def generate_security_patch(finding: dict) -> SecurityPatch | None:
    """Generate a security hardening patch"""
    rule = finding.get("rule", "")
    file = finding.get("file", "")
    line = finding.get("line", 0)
    
    if rule == "insecure-secret-handling":
        return generate_env_var_patch(file, line)
    
    return None


def generate_env_var_patch(file: str, line_num: int) -> SecurityPatch | None:
    """Generate patch to move hardcoded secret to env var"""
    try:
        with open(file, 'r', encoding='utf-8') as f:
            lines = f.readlines()
        
        if line_num <= 0 or line_num > len(lines):
            return None
        
        original_line = lines[line_num - 1]
        
        # Find the secret pattern
        match = re.search(
            r'(\w+)\s*=\s*["\']([a-zA-Z0-9_\-]{10,})["\']',
            original_line
        )
        
        if not match:
            return None
        
        var_name = match.group(1).upper()
        
        # Create new line using env var
        if '.ts' in file or '.js' in file:
            new_line = original_line.replace(
                f'"{match.group(2)}"',
                f'process.env.{var_name}'
            ).replace(
                f"'{match.group(2)}'",
                f'process.env.{var_name}'
            )
        else:  # Python
            new_line = original_line.replace(
                f'"{match.group(2)}"',
                f'os.environ.get("{var_name}")'
            ).replace(
                f"'{match.group(2)}'",
                f"os.environ.get('{var_name}')"
            )
        
        # Generate diff
        import difflib
        original = lines.copy()
        lines[line_num - 1] = new_line
        
        diff = ''.join(difflib.unified_diff(
            original,
            lines,
            fromfile=f'a/{file}',
            tofile=f'b/{file}'
        ))
        
        return SecurityPatch(
            file=file,
            diff=diff,
            confidence=0.85,
            description=f"Move hardcoded secret to environment variable {var_name}",
            owasp_category="A02:2021",
            breaking_change=False
        )
        
    except Exception:
        return None
