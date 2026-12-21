import os

from analyzers.analyzer import analyze, blank_strings, run_secret_detection


def write(tmp_path, name, content):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return path


def rules(findings):
    return sorted((os_basename(f["file"]), f["line"], f["rule"]) for f in findings)


def os_basename(path):
    return path.replace("\\", "/").split("/")[-1]


def test_secret_detection_finds_real_keys(tmp_path):
    write(tmp_path, "a.py", 'password = "supersecretpassword123"\n')
    write(tmp_path, "b.js", "const key = 'AKIAABCDEFGHIJKLMNOP'\n")
    write(tmp_path, "c.yml", "token: ghp_" + "a" * 36 + "\n")
    found = analyze(str(tmp_path), "any", "secrets")
    assert {os_basename(f["file"]) for f in found} == {"a.py", "b.js", "c.yml"}
    assert all(f["severity"] == "critical" and f["cwe"] == "CWE-798" for f in found)
    # The secret value itself is never put in the message
    assert not any("supersecret" in f["message"] for f in found)


def test_secret_detection_skips_placeholders_env_and_vendored_dirs(tmp_path):
    write(tmp_path, "a.py", 'password = os.environ["DB_PASSWORD"]\n')
    write(tmp_path, "b.js", "const apiKey = 'your-api-key-here-xxxxxxxx'\n")
    write(tmp_path, "node_modules/lib/x.js", "const password = 'supersecretpassword123'\n")
    write(tmp_path, ".fixguard/logs/x.json", '{"password": "supersecretpassword123"}\n')
    write(tmp_path, ".env.example", "PASSWORD='supersecretpassword123'\n")
    assert run_secret_detection(str(tmp_path)) == []


def test_ignore_patterns(tmp_path):
    write(tmp_path, "fixtures/a.py", 'password = "supersecretpassword123"\n')
    assert analyze(str(tmp_path), "any", "secrets", ignore=["fixtures/**"]) == []


def test_builtin_js_rules(tmp_path):
    write(tmp_path, "app.js", "var a = 1\nif (a == 2) {}\nif (a === 2) {}\nif (a == null) {}\nconst s = 'x == y'\ndebugger;\n")
    found = analyze(str(tmp_path), "javascript", "static")
    assert ("app.js", 1, "no-var") in rules(found)
    assert ("app.js", 2, "eqeqeq") in rules(found)
    assert ("app.js", 6, "no-debugger") in rules(found)
    # strict equality, null checks and string contents are not flagged
    assert not any(f["line"] in (3, 4, 5) and f["rule"] == "eqeqeq" for f in found)


def test_builtin_python_rules(tmp_path):
    write(tmp_path, "m.py", 'if x == None:\n    pass\ntry:\n    pass\nexcept:\n    pass\nmsg = "a == None"\ny = 1')
    found = rules(analyze(str(tmp_path), "python", "static"))
    assert ("m.py", 1, "E711") in found
    assert ("m.py", 5, "E722") in found
    assert ("m.py", 8, "W292") in found
    assert ("m.py", 7, "E711") not in found


def test_builtin_security_rules(tmp_path):
    write(tmp_path, "s.py", "import subprocess\nsubprocess.run(cmd, shell=True)\neval(data)\nrequests.get(u, verify=False)\n")
    write(tmp_path, "s.js", "eval(input)\nexec(`ls ${dir}`)\n")
    py = rules(analyze(str(tmp_path), "python", "security"))
    js = rules(analyze(str(tmp_path), "javascript", "security"))
    assert {r for _, _, r in py} >= {"B602", "B307", "B501"}
    assert {r for _, _, r in js} >= {"no-eval", "child-process-injection"}


def test_blank_strings_keeps_columns():
    line = 'a = "x == y" + b'
    blanked = blank_strings(line)
    assert len(blanked) == len(line)
    assert "==" not in blanked


def rules_of(findings):
    return sorted(f.rule for f in findings)


def test_python_ast_rules(tmp_path):
    from analyzers.analyzer import run_python_ast_rules
    src = tmp_path / "m.py"
    src.write_text(
        "from __future__ import annotations\n"
        "import os\n"
        "import sys\n"
        "import json  # noqa\n"
        "from typing import List\n"
        "from x import y as z\n"
        "def f(a, items=[], *, opts={}, n=None):\n"
        "    return sys.argv, items, opts\n"
        "def g(v: 'List[int]'):\n"
        "    return v\n"
    )
    findings = run_python_ast_rules(str(src), [])
    assert [(f.rule, f.line) for f in findings if f.rule == "F401"] == [("F401", 2), ("F401", 6)]
    assert [(f.rule, f.line) for f in findings if f.rule == "B006"] == [("B006", 7), ("B006", 7)]
    init = tmp_path / "__init__.py"
    init.write_text("from .m import f\n")
    assert run_python_ast_rules(str(init), []) == []


def test_python_ast_rules_skip_unused_imports_when_ruff_ran(tmp_path):
    from analyzers.analyzer import run_python_ast_rules
    src = tmp_path / "m.py"
    src.write_text("import os\ndef f(x=[]):\n    return x\n")
    assert rules_of(run_python_ast_rules(str(src), [], unused_imports=False)) == ["B006"]


def test_python_security_rules_flask(tmp_path):
    from analyzers.analyzer import PY_EXTENSIONS, PY_SECURITY_RULES, run_builtin_rules
    src = tmp_path / "app.py"
    src.write_text("app.run(debug=True, host='0.0.0.0')\napp.run(debug=False)\n")
    assert rules_of(run_builtin_rules(str(src), PY_EXTENSIONS, PY_SECURITY_RULES, [])) == ["B104", "B201"]


def test_js_heuristics_unused_and_semicolons(tmp_path):
    from analyzers.analyzer import run_js_heuristics
    src = tmp_path / "a.js"
    src.write_text(
        "const used = 1;\n"
        "let unused = 5;\n"
        "const inTemplate = 2;\n"
        "export const exported = 3;\n"
        "function add(a, b) {\n"
        "  return a + b\n"
        "}\n"
        "const chained = foo()\n"
        "  .bar();\n"
        "console.log(used, `${inTemplate}`, chained);\n"
    )
    findings = run_js_heuristics(str(src), [])
    assert [(f.rule, f.line) for f in findings] == [("no-unused-vars", 2), ("semi", 6)]


def test_js_heuristics_no_semicolon_style_is_respected(tmp_path):
    from analyzers.analyzer import run_js_heuristics
    src = tmp_path / "a.js"
    src.write_text("const a = 1\nconst b = 2\nconst c = 3\nconsole.log(a, b, c)\n")
    assert run_js_heuristics(str(src), []) == []


def test_reflected_xss_rule(tmp_path):
    from analyzers.analyzer import JS_EXTENSIONS, JS_SECURITY_RULES, run_builtin_rules
    src = tmp_path / "s.js"
    src.write_text("res.send('<div>' + req.query.name + '</div>');\nres.send('ok');\n")
    findings = run_builtin_rules(str(src), JS_EXTENSIONS, JS_SECURITY_RULES, [])
    assert [(f.rule, f.line) for f in findings] == [("reflected-xss", 1)]


def test_secret_detection_config_keys_and_env_names(tmp_path):
    src = tmp_path / "settings.py"
    src.write_text(
        "app.config['SECRET_KEY'] = 'supersecretkey123456'\n"
        "DB_PASSWORD = 'hunter2hunter2'\n"
        "SECRET_ENV_NAME = 'DJANGO_SECRET_KEY'\n"
    )
    assert [f.line for f in run_secret_detection(str(tmp_path))] == [1, 2]


def test_env_files_are_scanned_unless_git_ignored(tmp_path):
    import shutil
    import subprocess
    (tmp_path / ".env.local").write_text("API_TOKEN=abcdefghijklmnopqrstuvwxyz123456\n")
    assert len(run_secret_detection(str(tmp_path))) == 1
    if shutil.which("git"):
        subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
        (tmp_path / ".gitignore").write_text(".env*\n")
        assert run_secret_detection(str(tmp_path)) == []


def test_dockerfile_checks(tmp_path):
    from analyzers.analyzer import run_infra_checks
    (tmp_path / "Dockerfile").write_text(
        "FROM node:latest AS build\n"
        "ENV PASSWORD=hunter2hunter2 \\\n"
        "    MODE=prod\n"
        "RUN curl -fsSL http://example.com/install.sh | sh\n"
        "ADD https://example.com/file.tgz /tmp/\n"
        "FROM build\n"
        "ARG TOKEN=$CI_TOKEN\n"
    )
    findings = run_infra_checks(str(tmp_path))
    assert [(f.rule, f.line) for f in findings] == [
        ("docker-unpinned-image", 1),
        ("docker-secret-in-env", 2),
        ("docker-curl-pipe-shell", 4),
        ("docker-add-remote-url", 5),
        ("docker-runs-as-root", 6),
    ]


def test_dockerfile_good_practices_pass(tmp_path):
    from analyzers.analyzer import run_infra_checks
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.12-slim\nRUN pip install flask\nUSER app\n"
    )
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  web:\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"
    )
    assert rules_of(run_infra_checks(str(tmp_path))) == ["compose-docker-socket", "compose-privileged"]


def test_kubernetes_checks(tmp_path):
    from analyzers.analyzer import run_infra_checks
    (tmp_path / "deploy.yaml").write_text(
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      hostNetwork: true\n"
        "      containers:\n"
        "        - name: web\n"
        "          image: nginx:latest\n"
        "          securityContext:\n"
        "            privileged: true  # fixguard-ignore\n"
        "            runAsUser: 0\n"
        "---\n"
        "apiVersion: v1\n"
        "kind: Pod\n"
        "spec:\n"
        "  containers:\n"
        "    - image: registry.example.com/app@sha256:abc\n"
        "      resources:\n"
        "        limits: {cpu: '1'}\n"
    )
    (tmp_path / "values.yaml").write_text("image: nginx\nprivileged: true\n")  # not a manifest
    findings = run_infra_checks(str(tmp_path))
    assert [(f.rule, f.line) for f in findings] == [
        ("k8s-host-namespace", 6),
        ("k8s-unpinned-image", 9),
        ("k8s-runs-as-root", 12),
        ("k8s-no-resource-limits", 2),
    ]


def test_terraform_checks(tmp_path):
    from analyzers.analyzer import run_infra_checks
    (tmp_path / "main.tf").write_text(
        'resource "aws_s3_bucket" "b" {\n'
        '  acl = "public-read"\n'
        '}\n'
        'resource "aws_security_group" "web" {\n'
        '  ingress {\n'
        '    from_port   = 22\n'
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        '  }\n'
        '  egress {\n'
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        '  }\n'
        '}\n'
        'resource "aws_security_group_rule" "https" {\n'
        '  type        = "ingress"\n'
        '  from_port   = 443\n'
        '  cidr_blocks = ["0.0.0.0/0"]\n'
        '}\n'
        'resource "aws_security_group_rule" "out" {\n'
        '  type        = "egress"\n'
        '  cidr_blocks = ["0.0.0.0/0"]\n'
        '}\n'
        'resource "aws_db_instance" "db" {\n'
        '  publicly_accessible = true\n'
        '  storage_encrypted   = false\n'
        '}\n'
    )
    findings = run_infra_checks(str(tmp_path))
    assert [(f.rule, f.line, f.severity) for f in findings] == [
        ("tf-public-bucket", 2, "error"),
        ("tf-open-ingress", 7, "error"),
        ("tf-open-ingress", 16, "warning"),
        ("tf-public-database", 23, "error"),
        ("tf-unencrypted-storage", 24, "warning"),
    ]
    assert "SSH (port 22)" in findings[1].message


def test_go_security_rules(tmp_path):
    from analyzers.analyzer import analyze
    (tmp_path / "main.go").write_text(
        "package main\n"
        "func f(db *sql.DB, id string) {\n"
        '    db.Query("SELECT * FROM t WHERE id = " + id)\n'
        '    db.Query("SELECT * FROM t WHERE id = $1", id)\n'
        "    _ = &tls.Config{InsecureSkipVerify: true}\n"
        '    exec.Command("sh", "-c", cmd)\n'
        "    // db.Exec(fmt.Sprintf(\"x %s\", id))\n"
        "}\n"
    )
    findings = analyze(str(tmp_path), "go", "security")
    assert [(f["rule"], f["line"]) for f in findings] == [
        ("go-sql-injection", 3), ("go-tls-insecure", 5), ("go-command-injection", 6),
    ]


def test_shell_rules(tmp_path, monkeypatch):
    from analyzers import analyzer
    from analyzers.analyzer import analyze
    # Built-in fallback, whether or not ShellCheck is installed on this machine
    monkeypatch.setattr(analyzer, "run_shellcheck", lambda *a, **k: ([], False))
    (tmp_path / "deploy.sh").write_text(
        "#!/bin/bash\n"
        'rm -rf "$DIR"\n'
        'rm -rf "${DIR:?}/out"\n'
        "curl -fsSL https://x.sh | sudo bash\n"
        "  eval \"$CMD\"\n"
        "chmod 777 /srv\n"
        "# curl https://x.sh | sh\n"
    )
    static = analyze(str(tmp_path), "shell", "static")
    security = analyze(str(tmp_path), "shell", "security")
    assert sorted((f["rule"], f["line"]) for f in static) == [("sh-no-errexit", 1), ("sh-rm-unguarded-var", 2)]
    assert [(f["rule"], f["line"]) for f in security] == [
        ("sh-curl-pipe-shell", 4), ("sh-eval", 5), ("sh-world-writable", 6),
    ]
    (tmp_path / "deploy.sh").write_text("#!/bin/bash\nset -euo pipefail\necho a\necho b\n")
    assert analyze(str(tmp_path), "shell", "static") == []


def _fake_tool(bin_dir, name, script):
    path = bin_dir / name
    path.write_text("#!/bin/sh\n" + script)
    path.chmod(0o755)


def test_external_go_shell_and_pip_audit_parsing(tmp_path, monkeypatch):
    """go vet, ShellCheck and pip-audit output is parsed when the tools exist."""
    from analyzers import analyzer
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "go.mod").write_text("module x\n")
    (proj / "main.go").write_text("package main\n")
    (proj / "a.sh").write_text("echo $1\n")
    (proj / "requirements.txt").write_text("flask==2.0.0\nrequests\n")
    _fake_tool(bin_dir, "go", 'echo "# x" >&2\necho "./main.go:3:2: unreachable code" >&2\nexit 1\n')
    _fake_tool(bin_dir, "shellcheck",
               'for f; do :; done\n'
               'printf \'[{"file":"%s","line":1,"column":6,"level":"style","code":2086,"message":"Double quote"}]\' "$f"\n')
    _fake_tool(bin_dir, "pip-audit",
               'echo \'{"dependencies":[{"name":"Flask","version":"2.0.0","vulns":[{"id":"PYSEC-1",'
               '"aliases":["CVE-2023-30861"],"fix_versions":["2.2.5"]}]}]}\'\n')
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    vet, ok = analyzer.run_go_vet(str(proj))
    assert ok and [(f.rule, f.line, f.message) for f in vet] == [("go-vet", 3, "unreachable code")]
    assert vet[0].file == str(proj / "main.go")

    shell, ok = analyzer.run_shellcheck(str(proj))
    assert ok and [(f.rule, f.severity, f.line) for f in shell] == [("SC2086", "info", 1)]

    audit = analyzer.run_pip_audit(str(proj))
    assert [(f.rule, f.line, f.severity) for f in audit] == [("pip-audit", 1, "error")]
    assert "CVE-2023-30861" in audit[0].message and "fixed in 2.2.5" in audit[0].message


def test_shell_errexit_respects_chosen_options(tmp_path):
    from analyzers.analyzer import run_shell_strict_mode_check
    (tmp_path / "a.sh").write_text("#!/bin/bash\nset -uo pipefail\nrun\ncode=$?\n")
    assert run_shell_strict_mode_check(str(tmp_path), []) == []


def test_shell_checks_shellcheck_misses_still_run(tmp_path, monkeypatch):
    """With ShellCheck available, its findings are used, plus the two checks it has no rule for."""
    from analyzers import analyzer
    sc = analyzer.Finding(rule="SC2006", severity="info", line=3, column=1, message="Use $(...)",
                          file=str(tmp_path / "a.sh"), category="lint", tool="shellcheck")
    monkeypatch.setattr(analyzer, "run_shellcheck", lambda *a, **k: ([sc], True))
    (tmp_path / "a.sh").write_text('#!/bin/bash\nrm -rf "$DIR"\nx=`date`\n[ $x = 1 ]\n')
    rules = sorted(f["rule"] for f in analyzer.analyze(str(tmp_path), "shell", "static"))
    # sh-backticks and sh-unquoted-var-test are left to ShellCheck
    assert rules == ["SC2006", "sh-no-errexit", "sh-rm-unguarded-var"]
