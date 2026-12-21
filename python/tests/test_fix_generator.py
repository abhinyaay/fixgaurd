import hashlib

from fixers.fix_generator import generate_fix, get_available_fixers


def fix(tmp_path, content, rule, line, mode="safe-fix", name="m.py", column=0):
    path = tmp_path / name
    path.write_text(content)
    return generate_fix(str(path), {"rule": rule, "line": line, "column": column}, mode)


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
    py = fix(tmp_path, 'import os\napiKey = "abcdefghijklmnopqrstuv"\n', "secret-detection", 2, mode="guided-refactor")
    assert py["newContent"] == 'import os\napiKey = os.environ.get("API_KEY")\n'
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


def test_secret_fix_needs_import_os_in_python(tmp_path):
    # Adding the import would shift the line numbers of later fixes
    assert fix(tmp_path, 'apiKey = "abcdefghijklmnopqrstuv"\n', "secret-detection", 1, mode="guided-refactor") is None


def test_env_var_names_keep_upper_snake_case(tmp_path):
    js = fix(tmp_path, 'const API_KEY = "sk_live_abcdefghijklmnopqrstuv";\n', "secret-detection", 1,
             mode="guided-refactor", name="a.ts")
    assert js["newContent"] == "const API_KEY = process.env.API_KEY;\n"
    py = fix(tmp_path, "import os\napp.config['SECRET_KEY'] = 'supersecretkey123456'\n", "secret-detection", 2,
             mode="guided-refactor")
    assert py["newContent"].endswith("app.config['SECRET_KEY'] = os.environ.get(\"SECRET_KEY\")\n")


def test_security_fixes(tmp_path):
    assert fix(tmp_path, "data = yaml.load(f)\n", "B506", 1, mode="guided-refactor")["newContent"] == "data = yaml.safe_load(f)\n"
    assert fix(tmp_path, "data = yaml.load(f, Loader=yaml.FullLoader)\n", "B506", 1, mode="guided-refactor") is None
    assert fix(tmp_path, "r = requests.get(u, verify=False)\n", "B501", 1, mode="guided-refactor")["newContent"] == \
        "r = requests.get(u, verify=True)\n"
    js = fix(tmp_path, "const agent = new Agent({ rejectUnauthorized: false });\n", "tls-verification-disabled", 1,
             mode="guided-refactor", name="a.js")
    assert js["newContent"] == "const agent = new Agent({ rejectUnauthorized: true });\n"
    flask = fix(tmp_path, "import os\napp.run(debug=True)\n", "B201", 2, mode="guided-refactor")
    assert flask["newContent"] == 'import os\napp.run(debug=os.environ.get("FLASK_DEBUG") == "1")\n'
    assert fix(tmp_path, "app.run(debug=True)\n", "B201", 1, mode="guided-refactor") is None
    # None of these are safe enough for unattended auto-fix
    assert fix(tmp_path, "data = yaml.load(f)\n", "B506", 1, mode="safe-fix") is None


def test_unused_import_fix_rechecks_current_file(tmp_path):
    # e.g. an env-var fix earlier in the same run added os.environ
    assert fix(tmp_path, 'import os\nkey = os.environ.get("KEY")\n', "F401", 1) is None
    assert fix(tmp_path, "import numpy as np\nx = np.zeros(1)\n", "F401", 1) is None
    assert fix(tmp_path, "import numpy as np\nnumpy = 1\n", "F401", 1)["newContent"] == "numpy = 1\n"


def test_mutable_default_fix(tmp_path):
    src = 'def add(item, items=[]):\n    """Add."""\n    items.append(item)\n    return items\n'
    out = fix(tmp_path, src, "B006", 1, mode="guided-refactor", column=21)
    assert out["newContent"] == (
        'def add(item, items=None):\n    """Add."""\n    if items is None:\n        items = []\n'
        '    items.append(item)\n    return items\n'
    )
    kw = fix(tmp_path, "def f(*, opts={}):\n    return opts\n", "B006", 1, mode="guided-refactor", column=15)
    assert kw["newContent"] == "def f(*, opts=None):\n    if opts is None:\n        opts = {}\n    return opts\n"
    # Never auto-applied; annotated, complex and one-line functions are left to a human
    assert fix(tmp_path, src, "B006", 1, mode="safe-fix", column=21) is None
    assert fix(tmp_path, "def f(x: list = []):\n    return x\n", "B006", 1, mode="guided-refactor", column=17) is None
    assert fix(tmp_path, "def f(x=[1, 2]):\n    return x\n", "B006", 1, mode="guided-refactor", column=9) is None
    assert fix(tmp_path, "def f(x=[]): return x\n", "B006", 1, mode="guided-refactor", column=9) is None
