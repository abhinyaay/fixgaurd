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
