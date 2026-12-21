"""
Fix Generator - Rule-based fix generation

Generates deterministic, template-driven fixes for common issues.
Each patch carries:
  - a unified diff (for humans and the audit log)
  - the full new file content plus a hash of the content it was computed
    from, so the TypeScript layer can refuse to apply a stale patch instead
    of corrupting the file.

Rules:
- Fixes must be deterministic
- Template-driven with zero hallucination
- Anything that might change behaviour gets a confidence below the
  safe-fix threshold (0.9) so it is only ever proposed, never auto-applied
"""

from __future__ import annotations

import ast
import os
import re
import sys
from dataclasses import asdict, dataclass

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import env_var_name, make_unified_diff, read_lines, sha256_text  # noqa: E402


@dataclass
class Patch:
    """A code patch"""
    file: str
    diff: str
    confidence: float  # 0.0 to 1.0
    description: str
    rule: str = ""
    line: int = 0
    originalHash: str = ""
    newContent: str = ""


SAFE_FIX_THRESHOLD = 0.9
GUIDED_THRESHOLD = 0.6

# Fix templates for common issues
FIX_TEMPLATES = {
    # ESLint / built-in JS rules
    "no-unused-vars": {"description": "Remove unused variable", "confidence": 0.75, "fix_type": "remove_statement"},
    "@typescript-eslint/no-unused-vars": {"description": "Remove unused variable", "confidence": 0.75, "fix_type": "remove_statement"},
    "semi": {"description": "Add missing semicolon", "confidence": 0.95, "fix_type": "append_semicolon"},
    "quotes": {"description": "Use single quotes", "confidence": 0.9, "fix_type": "normalize_quotes"},
    "no-console": {"description": "Remove console statement", "confidence": 0.8, "fix_type": "remove_statement"},
    "no-debugger": {"description": "Remove debugger statement", "confidence": 0.95, "fix_type": "remove_statement"},
    # == and === differ when operand types differ, so never auto-apply
    "eqeqeq": {"description": "Use strict equality", "confidence": 0.8, "fix_type": "strict_equality"},
    "prefer-const": {"description": "Use const for never-reassigned variable", "confidence": 0.95, "fix_type": "let_to_const"},
    # var is function scoped, let is block scoped: can change behaviour
    "no-var": {"description": "Use let instead of var", "confidence": 0.8, "fix_type": "var_to_let"},
    "no-trailing-spaces": {"description": "Remove trailing whitespace", "confidence": 0.99, "fix_type": "trim_trailing"},
    "eol-last": {"description": "Add newline at end of file", "confidence": 0.99, "fix_type": "add_final_newline"},

    # Python (Ruff / pycodestyle / built-in)
    "E501": {"description": "Line too long - manual review needed", "confidence": 0.3, "fix_type": "manual"},
    "F401": {"description": "Remove unused import", "confidence": 0.92, "fix_type": "remove_single_import"},
    "F841": {"description": "Remove unused variable", "confidence": 0.75, "fix_type": "remove_statement"},
    "E303": {"description": "Remove extra blank line", "confidence": 0.95, "fix_type": "remove_blank_line"},
    "W291": {"description": "Remove trailing whitespace", "confidence": 0.99, "fix_type": "trim_trailing"},
    "W293": {"description": "Remove whitespace on blank line", "confidence": 0.99, "fix_type": "trim_trailing"},
    "W292": {"description": "Add newline at end of file", "confidence": 0.99, "fix_type": "add_final_newline"},
    "E711": {"description": "Use 'is None' / 'is not None'", "confidence": 0.95, "fix_type": "none_comparison"},
    # x == True and x is True differ for truthy non-bool values
    "E712": {"description": "Use 'is True' / 'is False'", "confidence": 0.75, "fix_type": "bool_comparison"},

    # Security
    "secret-detection": {"description": "Move hardcoded secret to an environment variable", "confidence": 0.7, "fix_type": "env_variable"},
    "insecure-secret-handling": {"description": "Move hardcoded secret to an environment variable", "confidence": 0.7, "fix_type": "env_variable"},
    "sql-injection": {"description": "Use a parameterized query", "confidence": 0.6, "fix_type": "manual"},
    "potential-xss": {"description": "Sanitize user input", "confidence": 0.6, "fix_type": "manual"},
    # yaml.safe_load rejects custom tags that yaml.load accepted
    "B506": {"description": "Use yaml.safe_load", "confidence": 0.85, "fix_type": "yaml_safe_load"},
    "B501": {"description": "Re-enable TLS certificate verification", "confidence": 0.8, "fix_type": "enable_tls_verify"},
    "tls-verification-disabled": {"description": "Re-enable TLS certificate verification", "confidence": 0.8, "fix_type": "enable_tls_verify"},
    "B201": {"description": "Read debug mode from the FLASK_DEBUG environment variable", "confidence": 0.7, "fix_type": "debug_from_env"},
    # Callers that relied on the shared list/dict would see a change
    "B006": {"description": "Default to None and create the value inside the function", "confidence": 0.8, "fix_type": "mutable_default"},
}


def _line_ending(line: str) -> str:
    if line.endswith("\r\n"):
        return "\r\n"
    return "\n" if line.endswith("\n") else ""


def _brackets_balanced(text: str) -> bool:
    depth = 0
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if depth < 0:
            return False
    return depth == 0


def _is_standalone_statement(line: str) -> bool:
    """True when removing this one line cannot leave half a statement behind."""
    body = line.strip()
    if not body or not _brackets_balanced(body):
        return False
    # A line that continues onto the next one is not standalone.
    if body.endswith((",", "+", "-", "*", "/", "=", "(", "[", "{", "&&", "||", "?", ":", "\\")):
        return False
    # A bare `if (x) console.log()` style line would leave a dangling branch.
    if re.match(r"^(if|else|for|while|return)\b", body):
        return False
    return True


def _apply_fix(lines: list[str], idx: int, fix_type: str, file: str, column: int = 0) -> list[str] | None:
    """Return the new list of lines, or None if the fix cannot be applied safely."""
    line = lines[idx]
    eol = _line_ending(line)
    body = line[: len(line) - len(eol)] if eol else line
    new = list(lines)

    if fix_type == "remove_statement":
        if not _is_standalone_statement(body):
            return None
        del new[idx]
    elif fix_type == "remove_single_import":
        match = re.match(r"^\s*(?:import\s+([\w.]+)(?:\s+as\s+(\w+))?|from\s+[\w.]+\s+import\s+(\w+)(?:\s+as\s+(\w+))?)\s*$", body)
        if not match:
            return None  # multi-name imports need a human
        bound = match.group(2) or match.group(4) or match.group(3) or (match.group(1) or "").split(".")[0]
        # Earlier fixes in this run may have started using the name (e.g. os.environ)
        rest = "".join(line for i, line in enumerate(lines) if i != idx)
        if re.search(r"(?<![\w.])" + re.escape(bound) + r"\b", rest):
            return None
        del new[idx]
    elif fix_type == "remove_blank_line":
        if body.strip():
            return None
        del new[idx]
    elif fix_type == "append_semicolon":
        if body.rstrip().endswith((";", "{", "}", ",")):
            return None
        new[idx] = body.rstrip() + ";" + eol
    elif fix_type == "normalize_quotes":
        if "'" in body or "\\" in body:
            return None  # converting would need escaping
        new[idx] = re.sub(r'"([^"]*)"', r"'\1'", body) + eol
    elif fix_type == "strict_equality":
        new[idx] = re.sub(r"(?<=\s)(==|!=)(?=\s)", lambda m: m.group(1) + "=", body) + eol
    elif fix_type == "let_to_const":
        new[idx] = re.sub(r"\blet\b", "const", body, count=1) + eol
    elif fix_type == "var_to_let":
        new[idx] = re.sub(r"\bvar\b", "let", body, count=1) + eol
    elif fix_type == "trim_trailing":
        new[idx] = body.rstrip() + eol
    elif fix_type == "add_final_newline":
        if idx != len(lines) - 1 or eol:
            return None
        new[idx] = body + "\n"
    elif fix_type == "none_comparison":
        replaced = re.sub(r"!=\s*None\b", "is not None", body)
        replaced = re.sub(r"==\s*None\b", "is None", replaced)
        new[idx] = replaced + eol
    elif fix_type == "bool_comparison":
        replaced = re.sub(r"!=\s*(True|False)\b", r"is not \1", body)
        replaced = re.sub(r"==\s*(True|False)\b", r"is \1", replaced)
        new[idx] = replaced + eol
    elif fix_type == "env_variable":
        match = re.search(r"(\w+)[\"']?\]?\s*[:=]\s*([\"'])([^\"']+)\2", body)
        if not match:
            return None
        var_name = env_var_name(match.group(1))
        literal = match.group(0)[match.start(2) - match.start(0):]
        if file.endswith(".py"):
            if not _imports_os(lines):
                return None  # adding an import would shift the lines of later fixes
            replacement = f'os.environ.get("{var_name}")'
        elif file.endswith((".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")):
            replacement = f"process.env.{var_name}"
        else:
            return None  # JSON / YAML etc: no safe in-place replacement
        new[idx] = body.replace(literal, replacement, 1) + eol
    elif fix_type == "yaml_safe_load":
        if "Loader" in body:
            return None  # an explicit loader needs a human decision
        new[idx] = re.sub(r"\byaml\.load\s*\(", "yaml.safe_load(", body, count=1) + eol
    elif fix_type == "enable_tls_verify":
        replaced = re.sub(r"\bverify\s*=\s*False\b", "verify=True", body)
        replaced = re.sub(r"\brejectUnauthorized\s*:\s*false\b", "rejectUnauthorized: true", replaced)
        new[idx] = replaced + eol
    elif fix_type == "mutable_default":
        return _fix_mutable_default(lines, idx, column)
    elif fix_type == "debug_from_env":
        if not file.endswith(".py") or not _imports_os(lines):
            return None
        new[idx] = re.sub(r"\bdebug\s*=\s*True\b", 'debug=os.environ.get("FLASK_DEBUG") == "1"', body, count=1) + eol
    else:  # "manual" or unknown
        return None

    return new if new != lines else None


SIMPLE_MUTABLE_DEFAULTS = {"[]", "{}", "set()", "list()", "dict()"}


def _fix_mutable_default(lines: list[str], idx: int, column: int) -> list[str] | None:
    """def f(items=[]):  ->  def f(items=None):\n    if items is None:\n        items = []"""
    source = "".join(lines)
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        args = func.args
        positional = args.posonlyargs + args.args
        pairs = list(zip(positional[len(positional) - len(args.defaults):], args.defaults))
        pairs += [(a, d) for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None]
        for arg, default in pairs:
            if default.lineno != idx + 1 or (column and default.col_offset != column - 1):
                continue
            segment = ast.get_source_segment(source, default)
            if segment not in SIMPLE_MUTABLE_DEFAULTS or arg.annotation is not None:
                return None  # annotated or complex defaults need a human
            body = func.body
            first = body[0]
            if isinstance(first, ast.Expr) and isinstance(getattr(first, "value", None), ast.Constant) \
                    and isinstance(first.value.value, str):
                if len(body) == 1:
                    return None
                first = body[1]
            if first.lineno <= func.body[0].lineno and first.lineno == func.lineno:
                return None  # one-line function
            if first.lineno - 1 <= idx or first.col_offset == 0:
                return None
            line = lines[idx]
            pattern = re.compile(r"\b" + re.escape(arg.arg) + r"(\s*=\s*)" + re.escape(segment))
            if len(pattern.findall(line)) != 1:
                return None
            eol = _line_ending(line) or "\n"
            target_line = lines[first.lineno - 1]
            indent = target_line[: len(target_line) - len(target_line.lstrip())]
            step = "\t" if indent.startswith("\t") else "    "
            new = list(lines)
            new[idx] = pattern.sub(lambda m: arg.arg + m.group(1) + "None", line, count=1)
            insertion = [f"{indent}if {arg.arg} is None:{eol}", f"{indent}{step}{arg.arg} = {segment}{eol}"]
            new[first.lineno - 1:first.lineno - 1] = insertion
            return new
    return None


def _imports_os(lines: list[str]) -> bool:
    return any(re.match(r"^\s*import\s+(.*,\s*)?os(\s*,.*)?\s*$|^\s*import\s+os\s+as\s+os\b", ln) for ln in lines)


def generate_fix(file: str, finding: dict, mode: str) -> dict | None:
    """
    Generate a fix for a finding

    Args:
        file: Path to the file
        finding: The finding to fix (dict with rule, line, message, ...)
        mode: 'safe-fix' or 'guided-refactor'

    Returns:
        Patch dict or None if no fix is available
    """
    rule = finding.get("rule", "")
    template = FIX_TEMPLATES.get(rule)
    if not template:
        return None

    min_confidence = SAFE_FIX_THRESHOLD if mode == "safe-fix" else GUIDED_THRESHOLD
    if template["confidence"] < min_confidence:
        return None

    lines = read_lines(file)
    if lines is None:
        return None

    line_num = int(finding.get("line", 0) or 0)
    if line_num <= 0 or line_num > len(lines):
        return None

    updated = _apply_fix(lines, line_num - 1, template["fix_type"], file, int(finding.get("column", 0) or 0))
    if updated is None:
        return None

    description = template["description"]

    original_text = "".join(lines)
    return asdict(Patch(
        file=file,
        diff=make_unified_diff(lines, updated, file),
        confidence=template["confidence"],
        description=f"{description} (line {line_num})",
        rule=rule,
        line=line_num,
        originalHash=sha256_text(original_text),
        newContent="".join(updated),
    ))


def get_available_fixers() -> list[dict]:
    """Return list of available fix templates"""
    return [
        {
            "rule": rule,
            "description": template["description"],
            "confidence": template["confidence"],
            "fix_type": template["fix_type"],
            "auto_fixable": template["confidence"] >= SAFE_FIX_THRESHOLD and template["fix_type"] != "manual",
        }
        for rule, template in FIX_TEMPLATES.items()
    ]


def apply_diff(file: str, diff: str) -> bool:
    """Apply a unified diff to a file with the system `patch` tool."""
    import subprocess
    try:
        result = subprocess.run(["patch", "-p1", "--forward", file], input=diff, text=True, capture_output=True)
        return result.returncode == 0
    except OSError:
        return False
