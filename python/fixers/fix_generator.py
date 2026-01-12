"""
Fix Generator - Rule-based fix generation

This module generates deterministic, template-driven fixes for common issues.
Fixes are returned as unified diffs that can be applied by the TypeScript layer.

Rules:
- Fixes must be deterministic
- Template-driven with zero hallucination
- AI may propose fixes but cannot apply directly
"""

import difflib
import re
from typing import Any
from dataclasses import dataclass, asdict


@dataclass
class Patch:
    """A code patch in unified diff format"""
    file: str
    diff: str
    confidence: float  # 0.0 to 1.0
    description: str


# Fix templates for common issues
FIX_TEMPLATES = {
    # ESLint fixes - JavaScript/TypeScript
    "no-unused-vars": {
        "description": "Remove unused variable",
        "confidence": 0.95,
        "pattern": r"^\s*(const|let|var)\s+(\w+)\s*=",
        "fix_type": "remove_line"
    },
    "semi": {
        "description": "Add missing semicolon",
        "confidence": 0.99,
        "fix_type": "append_semicolon"
    },
    "quotes": {
        "description": "Fix quote style",
        "confidence": 0.99,
        "fix_type": "normalize_quotes"
    },
    "no-console": {
        "description": "Remove console statement",
        "confidence": 0.85,
        "fix_type": "remove_line"
    },
    "eqeqeq": {
        "description": "Use strict equality",
        "confidence": 0.95,
        "fix_type": "strict_equality"
    },
    "prefer-const": {
        "description": "Use const instead of let for never-reassigned variables",
        "confidence": 0.98,
        "fix_type": "let_to_const"
    },
    "no-var": {
        "description": "Use let or const instead of var",
        "confidence": 0.95,
        "fix_type": "var_to_let"
    },
    "no-trailing-spaces": {
        "description": "Remove trailing whitespace",
        "confidence": 0.99,
        "fix_type": "trim_trailing"
    },
    "no-multiple-empty-lines": {
        "description": "Remove extra blank lines",
        "confidence": 0.95,
        "fix_type": "remove_line"
    },
    "indent": {
        "description": "Fix indentation",
        "confidence": 0.85,
        "fix_type": "fix_indent"
    },
    "comma-dangle": {
        "description": "Add trailing comma",
        "confidence": 0.95,
        "fix_type": "add_trailing_comma"
    },
    "@typescript-eslint/no-unused-vars": {
        "description": "Remove unused TypeScript variable",
        "confidence": 0.95,
        "fix_type": "remove_line"
    },
    
    # Python fixes (Ruff/Flake8)
    "E501": {
        "description": "Line too long - manual review needed",
        "confidence": 0.3,
        "fix_type": "manual"
    },
    "F401": {
        "description": "Remove unused import",
        "confidence": 0.95,
        "fix_type": "remove_line"
    },
    "F841": {
        "description": "Remove unused variable",
        "confidence": 0.90,
        "fix_type": "remove_line"
    },
    "E302": {
        "description": "Add blank lines after function/class definition",
        "confidence": 0.95,
        "fix_type": "add_blank_line"
    },
    "E303": {
        "description": "Remove extra blank lines",
        "confidence": 0.95,
        "fix_type": "remove_line"
    },
    "W291": {
        "description": "Remove trailing whitespace",
        "confidence": 0.99,
        "fix_type": "trim_trailing"
    },
    "W292": {
        "description": "Add newline at end of file",
        "confidence": 0.99,
        "fix_type": "add_final_newline"
    },
    "E711": {
        "description": "Use 'is None' instead of '== None'",
        "confidence": 0.98,
        "fix_type": "none_comparison"
    },
    "E712": {
        "description": "Use 'is True/False' instead of '== True/False'",
        "confidence": 0.95,
        "fix_type": "bool_comparison"
    },
    
    # Security fixes
    "secret-detection": {
        "description": "Move secret to environment variable",
        "confidence": 0.7,
        "fix_type": "env_variable"
    },
    "sql-injection": {
        "description": "Use parameterized query",
        "confidence": 0.6,
        "fix_type": "manual"
    },
    "xss": {
        "description": "Sanitize user input",
        "confidence": 0.6,
        "fix_type": "manual"
    },
}


def generate_fix(file: str, finding: dict, mode: str) -> dict | None:
    """
    Generate a fix for a finding
    
    Args:
        file: Path to the file
        finding: The finding to fix (dict with rule, line, message, etc.)
        mode: Fix mode ('safe-fix' or 'guided-refactor')
    
    Returns:
        Patch dict or None if no fix available
    """
    rule = finding.get("rule", "")
    template = FIX_TEMPLATES.get(rule)
    
    if not template:
        return None
    
    # Check confidence threshold for mode
    min_confidence = 0.9 if mode == "safe-fix" else 0.6
    if template["confidence"] < min_confidence:
        return None
    
    try:
        with open(file, 'r', encoding='utf-8') as f:
            lines = f.readlines()
    except Exception:
        return None
    
    line_num = finding.get("line", 0)
    if line_num <= 0 or line_num > len(lines):
        return None
    
    original_lines = lines.copy()
    fix_type = template["fix_type"]
    
    # Apply fix based on type
    if fix_type == "remove_line":
        lines = lines[:line_num-1] + lines[line_num:]
        
    elif fix_type == "append_semicolon":
        line = lines[line_num - 1].rstrip('\n')
        if not line.rstrip().endswith(';'):
            lines[line_num - 1] = line.rstrip() + ';\n'
            
    elif fix_type == "normalize_quotes":
        line = lines[line_num - 1]
        # Convert double quotes to single quotes
        lines[line_num - 1] = re.sub(r'"([^"]*)"', r"'\1'", line)
        
    elif fix_type == "strict_equality":
        line = lines[line_num - 1]
        lines[line_num - 1] = line.replace(' == ', ' === ').replace(' != ', ' !== ')
        
    elif fix_type == "env_variable":
        # For secrets, we propose moving to env var
        line = lines[line_num - 1]
        # Find the variable name and suggest env var
        match = re.search(r'(\w+)\s*[:=]\s*["\']([^"\']+)["\']', line)
        if match:
            var_name = match.group(1).upper()
            lines[line_num - 1] = line.replace(
                f'"{match.group(2)}"',
                f'process.env.{var_name}'
            ).replace(
                f"'{match.group(2)}'",
                f'process.env.{var_name}'
            )
    
    elif fix_type == "manual":
        # No automatic fix available
        return None
    
    # Generate unified diff
    diff = ''.join(difflib.unified_diff(
        original_lines,
        lines,
        fromfile=f'a/{file}',
        tofile=f'b/{file}',
        lineterm=''
    ))
    
    if not diff:  # No changes made
        return None
    
    patch = Patch(
        file=file,
        diff=diff,
        confidence=template["confidence"],
        description=template["description"]
    )
    
    return asdict(patch)


def get_available_fixers() -> list[dict]:
    """Return list of available fix templates"""
    return [
        {
            "rule": rule,
            "description": template["description"],
            "confidence": template["confidence"],
            "fix_type": template["fix_type"]
        }
        for rule, template in FIX_TEMPLATES.items()
    ]


def apply_diff(file: str, diff: str) -> bool:
    """
    Apply a unified diff to a file
    
    This is called by the TypeScript layer after approval.
    """
    try:
        import subprocess
        result = subprocess.run(
            ["patch", "-p0"],
            input=diff,
            text=True,
            capture_output=True
        )
        return result.returncode == 0
    except Exception:
        return False
