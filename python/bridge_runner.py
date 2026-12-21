"""
Entry point used by the TypeScript bridge.

Usage: python3 bridge_runner.py <module> <function>
Arguments are read as a JSON object from stdin, never interpolated into
source code, so file paths with quotes or backslashes are handled safely.
The result is written to stdout as a single JSON line.
"""

from __future__ import annotations

import importlib
import json
import os
import re
import sys

ALLOWED_MODULES = {
    "analyzers.analyzer",
    "fixers.fix_generator",
    "security.security_hardening",
    "testing.test_generator",
    "transformers.ast_transformer",
}
NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def main() -> int:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    if len(sys.argv) != 3:
        print(json.dumps({"success": False, "error": "usage: bridge_runner.py <module> <function>"}))
        return 2

    module_name, func_name = sys.argv[1], sys.argv[2]
    if module_name not in ALLOWED_MODULES or not NAME_RE.match(func_name) or func_name.startswith("_"):
        print(json.dumps({"success": False, "error": f"Not allowed: {module_name}.{func_name}"}))
        return 2

    try:
        raw = sys.stdin.read()
        kwargs = json.loads(raw) if raw.strip() else {}
        module = importlib.import_module(module_name)
        func = getattr(module, func_name)
        result = func(**kwargs)
        sys.stdout.write(json.dumps({"success": True, "data": result}) + "\n")
        return 0
    except Exception as exc:  # report every failure as data, never crash the bridge
        sys.stdout.write(json.dumps({"success": False, "error": f"{type(exc).__name__}: {exc}"}) + "\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
