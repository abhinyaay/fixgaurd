"""
Code Analyzer - Static and security analysis wrappers

This module wraps various analysis tools and normalizes their output
into a common Finding format for the TypeScript orchestration layer.
"""

import json
import subprocess
import os
from typing import Any
from dataclasses import dataclass, asdict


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


def health_check() -> bool:
    """Health check for the analyzer module"""
    return True


def analyze(file: str, language: str, analyzerType: str) -> list[dict]:
    """
    Run analysis on a file or directory
    
    Args:
        file: Path to analyze
        language: Programming language (typescript, javascript, python, etc.)
        analyzerType: Type of analysis ('static' or 'security')
    
    Returns:
        List of findings in normalized format
    """
    findings = []
    
    if analyzerType == "static":
        findings = run_static_analysis(file, language)
    elif analyzerType == "security":
        findings = run_security_analysis(file, language)
    
    return [asdict(f) for f in findings]


def run_static_analysis(file: str, language: str) -> list[Finding]:
    """Run static analysis tools based on language"""
    findings = []
    
    if language in ("typescript", "javascript"):
        findings.extend(run_eslint(file))
    elif language == "python":
        findings.extend(run_ruff(file))
    
    return findings


def run_security_analysis(file: str, language: str) -> list[Finding]:
    """Run security scanning tools"""
    findings = []
    
    if language in ("typescript", "javascript"):
        findings.extend(run_npm_audit(file))
    elif language == "python":
        findings.extend(run_bandit(file))
    
    # Always run secret detection
    findings.extend(run_secret_detection(file))
    
    return findings


def run_eslint(file: str) -> list[Finding]:
    """Run ESLint and parse results"""
    findings = []
    
    try:
        # Check if ESLint is available
        result = subprocess.run(
            ["npx", "eslint", "--format", "json", file],
            capture_output=True,
            text=True,
            cwd=os.path.dirname(file) or "."
        )
        
        if result.stdout:
            eslint_output = json.loads(result.stdout)
            for file_result in eslint_output:
                for msg in file_result.get("messages", []):
                    severity = "error" if msg.get("severity") == 2 else "warning"
                    findings.append(Finding(
                        rule=msg.get("ruleId", "unknown"),
                        severity=severity,
                        line=msg.get("line", 0),
                        column=msg.get("column", 0),
                        message=msg.get("message", ""),
                        file=file_result.get("filePath", file),
                        category="lint"
                    ))
    except (subprocess.SubprocessError, json.JSONDecodeError, FileNotFoundError):
        # ESLint not available or failed
        pass
    
    return findings


def run_ruff(file: str) -> list[Finding]:
    """Run Ruff linter for Python"""
    findings = []
    
    try:
        result = subprocess.run(
            ["ruff", "check", "--output-format", "json", file],
            capture_output=True,
            text=True
        )
        
        if result.stdout:
            ruff_output = json.loads(result.stdout)
            for issue in ruff_output:
                findings.append(Finding(
                    rule=issue.get("code", "unknown"),
                    severity="warning",
                    line=issue.get("location", {}).get("row", 0),
                    column=issue.get("location", {}).get("column", 0),
                    message=issue.get("message", ""),
                    file=issue.get("filename", file),
                    category="lint"
                ))
    except (subprocess.SubprocessError, json.JSONDecodeError, FileNotFoundError):
        pass
    
    return findings


def run_npm_audit(directory: str) -> list[Finding]:
    """Run npm audit for dependency vulnerabilities"""
    findings = []
    
    try:
        result = subprocess.run(
            ["npm", "audit", "--json"],
            capture_output=True,
            text=True,
            cwd=directory
        )
        
        if result.stdout:
            audit_output = json.loads(result.stdout)
            vulnerabilities = audit_output.get("vulnerabilities", {})
            
            for name, vuln in vulnerabilities.items():
                severity_map = {
                    "critical": "critical",
                    "high": "error",
                    "moderate": "warning",
                    "low": "info"
                }
                findings.append(Finding(
                    rule=f"npm-audit-{name}",
                    severity=severity_map.get(vuln.get("severity", "info"), "info"),
                    line=0,
                    column=0,
                    message=f"Vulnerability in {name}: {vuln.get('via', [])}",
                    file="package.json",
                    category="security",
                    cwe=vuln.get("cwe", ""),
                ))
    except (subprocess.SubprocessError, json.JSONDecodeError, FileNotFoundError):
        pass
    
    return findings


def run_bandit(file: str) -> list[Finding]:
    """Run Bandit security scanner for Python"""
    findings = []
    
    try:
        result = subprocess.run(
            ["bandit", "-f", "json", "-r", file],
            capture_output=True,
            text=True
        )
        
        if result.stdout:
            bandit_output = json.loads(result.stdout)
            for issue in bandit_output.get("results", []):
                severity_map = {"HIGH": "error", "MEDIUM": "warning", "LOW": "info"}
                findings.append(Finding(
                    rule=issue.get("test_id", "unknown"),
                    severity=severity_map.get(issue.get("issue_severity", "LOW"), "info"),
                    line=issue.get("line_number", 0),
                    column=0,
                    message=issue.get("issue_text", ""),
                    file=issue.get("filename", file),
                    category="security",
                    cwe=issue.get("issue_cwe", {}).get("id", ""),
                ))
    except (subprocess.SubprocessError, json.JSONDecodeError, FileNotFoundError):
        pass
    
    return findings


def run_secret_detection(file: str) -> list[Finding]:
    """Detect hardcoded secrets and API keys"""
    import re
    
    findings = []
    
    # Patterns for common secrets
    secret_patterns = [
        (r'(?i)(api[_-]?key|apikey)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})', "API Key"),
        (r'(?i)(secret|password|passwd|pwd)\s*[:=]\s*["\']([^"\']{8,})', "Secret/Password"),
        (r'(?i)(aws[_-]?access[_-]?key[_-]?id)\s*[:=]\s*["\']?([A-Z0-9]{20})', "AWS Key"),
        (r'(?i)(private[_-]?key)\s*[:=]', "Private Key"),
        (r'ghp_[a-zA-Z0-9]{36}', "GitHub Token"),
        (r'sk-[a-zA-Z0-9]{48}', "OpenAI Key"),
        (r'AKIA[0-9A-Z]{16}', "AWS Access Key"),
    ]
    
    if os.path.isfile(file):
        files_to_check = [file]
    else:
        files_to_check = []
        for root, _, filenames in os.walk(file):
            for filename in filenames:
                if filename.endswith(('.js', '.ts', '.py', '.json', '.yaml', '.yml', '.env')):
                    files_to_check.append(os.path.join(root, filename))
    
    for filepath in files_to_check:
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    for pattern, secret_type in secret_patterns:
                        if re.search(pattern, line):
                            findings.append(Finding(
                                rule="secret-detection",
                                severity="critical",
                                line=line_num,
                                column=0,
                                message=f"Potential {secret_type} detected",
                                file=filepath,
                                category="security",
                                cwe="CWE-798",
                                owasp="A3:2017-Sensitive Data Exposure"
                            ))
        except Exception:
            pass
    
    return findings
