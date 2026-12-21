import hashlib

from fixers.fix_generator import generate_fix, get_available_fixers


def fix(tmp_path, content, rule, line, mode="safe-fix", name="m.py"):
    path = tmp_path / name
    path.write_text(content)
    return generate_fix(str(path), {"rule": rule, "line": line}, mode)


def test_none_comparison_fix_carries_full_content_and_hash(tmp_path):
    content = "def f(x):\n    if x == None:\n        return 1\n"
    patch = fix(tmp_path, content, "E711", 2)
    assert patch["newContent"] == "def f(x):\n    if x is None:\n        return 1\n"
    assert patch["originalHash"] == hashlib.sha256(content.encode()).hexdigest()
    assert "-    if x == None:\n+    if x is None:\n" in patch["diff"]


def test_diff_lines_are_never_glued_together(tmp_path):
    patch = fix(tmp_path, "x = 1", "W292", 1)
    assert patch["newContent"] == "x = 1\n"
    assert "\\ No newline at end of file\n" in patch["diff"]
    assert "-x = 1\n" in patch["diff"] and "+x = 1\n" in patch["diff"]


def test_behaviour_changing_fixes_are_not_auto_applied(tmp_path):
    js = "var a = 1\nif (a == 2) {}\n"
    assert fix(tmp_path, js, "no-var", 1, name="a.js") is None
    assert fix(tmp_path, js, "eqeqeq", 2, name="a.js") is None
    assert fix(tmp_path, js, "eqeqeq", 2, mode="guided-refactor", name="a.js")["newContent"].endswith("if (a === 2) {}\n")


def test_remove_statement_refuses_partial_statements(tmp_path):
    multi = "console.log(\n  'x'\n)\n"
    assert fix(tmp_path, multi, "no-console", 1, mode="guided-refactor", name="a.js") is None
    inline = "if (x) console.log(1)\n"
    assert fix(tmp_path, inline, "no-console", 1, mode="guided-refactor", name="a.js") is None
    single = "a()\nconsole.log('x')\nb()\n"
    assert fix(tmp_path, single, "no-console", 2, mode="guided-refactor", name="a.js")["newContent"] == "a()\nb()\n"


def test_unused_import_only_removes_single_name_imports(tmp_path):
    assert fix(tmp_path, "import os\nx = 1\n", "F401", 1)["newContent"] == "x = 1\n"
    assert fix(tmp_path, "from os import path, sep\nx = sep\n", "F401", 1) is None


def test_secret_fix_is_language_aware(tmp_path):
    py = fix(tmp_path, 'apiKey = "abcdefghijklmnopqrstuv"\n', "secret-detection", 1, mode="guided-refactor")
    assert py["newContent"] == 'apiKey = os.environ.get("API_KEY")\n'
    js = fix(tmp_path, "const api_key = 'abcdefghijklmnopqrstuv'\n", "secret-detection", 1, mode="guided-refactor", name="a.js")
    assert js["newContent"] == "const api_key = process.env.API_KEY\n"
    assert fix(tmp_path, '{"api_key": "abcdefghijklmnopqrstuv"}\n', "secret-detection", 1, mode="guided-refactor", name="c.json") is None


def test_invalid_input_returns_none(tmp_path):
    assert fix(tmp_path, "x = 1\n", "E711", 99) is None
    assert fix(tmp_path, "x = 1\n", "unknown-rule", 1) is None
    assert generate_fix(str(tmp_path / "missing.py"), {"rule": "E711", "line": 1}, "safe-fix") is None


def test_crlf_line_endings_are_preserved(tmp_path):
    path = tmp_path / "w.py"
    path.write_bytes(b"if x == None:\r\n    pass\r\n")
    patch = generate_fix(str(path), {"rule": "E711", "line": 1}, "safe-fix")
    assert patch["newContent"] == "if x is None:\r\n    pass\r\n"


def test_fixer_catalog():
    catalog = {f["rule"]: f for f in get_available_fixers()}
    assert catalog["W291"]["auto_fixable"] is True
    assert catalog["eqeqeq"]["auto_fixable"] is False
    assert catalog["sql-injection"]["auto_fixable"] is False
