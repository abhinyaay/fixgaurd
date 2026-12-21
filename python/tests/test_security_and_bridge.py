import json
import os
import subprocess
import sys

from security.security_hardening import analyze

RUNNER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bridge_runner.py")


def test_sql_injection_patterns(tmp_path):
    (tmp_path / "a.js").write_text(
        "db.query('SELECT * FROM users WHERE id = ' + id)\n"
        "db.query(`DELETE FROM t WHERE id = ${id}`)\n"
        "alert('Please update ' + name)\n"
        "db.query('SELECT * FROM users WHERE id = ?', [id])\n"
    )
    (tmp_path / "b.py").write_text('cur.execute(f"UPDATE t SET a = {x}")\ncur.execute("SELECT * FROM t WHERE a = %s" % x)\n')
    found = [(os.path.basename(f["file"]), f["line"]) for f in analyze(str(tmp_path)) if f["rule"] == "sql-injection"]
    assert sorted(found) == [("a.js", 1), ("a.js", 2), ("b.py", 1), ("b.py", 2)]


def test_hardening_findings_have_owasp_and_cwe(tmp_path):
    (tmp_path / "app.js").write_text("app.get('/x', (req, res) => { el.innerHTML = req.query['q'] })\n")
    found = analyze(str(tmp_path))
    assert {f["rule"] for f in found} == {"missing-rate-limiting", "missing-input-validation", "potential-xss"}
    assert all(f["cwe"].startswith("CWE-") and f["owasp"] for f in found)


def test_rate_limit_not_flagged_when_configured(tmp_path):
    (tmp_path / "app.js").write_text("const rateLimit = require('express-rate-limit')\napp.get('/x', h)\n")
    assert not any(f["rule"] == "missing-rate-limiting" for f in analyze(str(tmp_path)))


def run_bridge(module, func, payload):
    proc = subprocess.run([sys.executable, RUNNER, module, func], input=json.dumps(payload), capture_output=True, text=True)
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_bridge_round_trip_with_awkward_paths(tmp_path):
    odd = tmp_path / "it's \"odd\" \\ dir"
    odd.mkdir()
    (odd / "a.py").write_text('password = "supersecretpassword123"\n')
    result = run_bridge("analyzers.analyzer", "analyze", {"file": str(odd), "language": "x", "analyzerType": "secrets"})
    assert result["success"] is True
    assert len(result["data"]) == 1


def test_bridge_rejects_unknown_modules_and_private_functions():
    assert run_bridge("os", "system", {"command": "echo hi"})["success"] is False
    assert run_bridge("analyzers.analyzer", "_strip_comment", {})["success"] is False


def test_bridge_reports_errors_as_data():
    result = run_bridge("analyzers.analyzer", "analyze", {"file": ".", "language": "x", "analyzerType": "nope"})
    assert result["success"] is False
    assert "Unknown analyzerType" in result["error"]
