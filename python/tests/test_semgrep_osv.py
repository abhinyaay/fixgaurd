"""Semgrep and OSV-Scanner integration (fixtures trimmed from real output)."""

import json
import os

import pytest

from analyzers import analyzer
from analyzers.analyzer import (
    parse_osv_output,
    parse_semgrep_output,
    run_osv_scanner,
    run_semgrep,
    semgrep_configs,
)

CWE_78 = "CWE-78: Improper Neutralization of Special Elements used in an OS Command"
CWE_89 = "CWE-89: Improper Neutralization of Special Elements used in an SQL Command"
OWASP = ["A01:2017 - Injection", "A03:2021 - Injection", "A05:2025 - Injection"]


def semgrep_result(path, line, check_id, severity, cwe, message="msg", category="security"):
    return {"check_id": check_id, "path": path, "start": {"line": line, "col": 5},
            "extra": {"message": message, "severity": severity,
                      "metadata": {"category": category, "cwe": [cwe] if cwe else [], "owasp": OWASP}}}


SEMGREP_OUTPUT = {"errors": [], "results": [
    semgrep_result("app.py", 6, "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true", "ERROR", CWE_78),
    # Two rules for one problem on one line: the more severe one is kept
    semgrep_result("app.py", 10, "python.lang.security.audit.formatted-sql-query.formatted-sql-query", "WARNING", CWE_89),
    semgrep_result("app.py", 10, "python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query", "ERROR", CWE_89),
    semgrep_result("src/Main.java", 5, "java.lang.security.audit.formatted-sql-string.formatted-sql-string", "ERROR", CWE_89,
                   message="Detected a formatted string in a SQL statement. This could lead to SQL injection if variables "
                           "in the SQL statement are not properly sanitized. Use a prepared statements "
                           "(java.sql.PreparedStatement) instead. You can obtain a PreparedStatement using "
                           "'connection.prepareStatement'."),
    semgrep_result("vendored/lib.py", 1, "x.y", "INFO", "", category="best-practice"),
]}


def test_parse_semgrep_output(tmp_path):
    findings = parse_semgrep_output(SEMGREP_OUTPUT, str(tmp_path), ["vendored/**"])
    assert [(os.path.relpath(f.file, tmp_path), f.line, f.rule, f.severity, f.cwe, f.owasp) for f in findings] == [
        ("app.py", 6, "python.lang.security.audit.subprocess-shell-true", "error", "CWE-78", "A03:2021"),
        ("app.py", 10, "python.sqlalchemy.security.sqlalchemy-execute-raw-query", "error", "CWE-89", "A03:2021"),
        ("src/Main.java", 5, "java.lang.security.audit.formatted-sql-string", "error", "CWE-89", "A03:2021"),
    ]
    assert all(f.tool == "semgrep" and f.category == "security" for f in findings)
    assert findings[2].message == "Detected a formatted string in a SQL statement."


def test_semgrep_rule_sets(tmp_path):
    assert semgrep_configs(str(tmp_path), []) == ["p/default"]
    (tmp_path / ".semgrep.yml").write_text("rules: []\n")
    assert semgrep_configs(str(tmp_path), []) == [str(tmp_path / ".semgrep.yml")]
    assert semgrep_configs(str(tmp_path), ["p/python", ".semgrep.yml"]) == ["p/python", str(tmp_path / ".semgrep.yml")]


def osv_package(name, version, ecosystem, vulns, max_severity=None):
    return {"package": {"name": name, "version": version, "ecosystem": ecosystem},
            "groups": [{"ids": [v["id"]], "max_severity": max_severity or ""} for v in vulns],
            "vulnerabilities": vulns}


def osv_vuln(vid, cve, name, fixes, git_fix=None, severity=None, summary=""):
    ranges = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": f}]} for f in fixes]
    if git_fix:
        ranges.append({"type": "GIT", "events": [{"introduced": "0"}, {"fixed": git_fix}]})
    vuln = {"id": vid, "aliases": [cve] if cve else [], "summary": summary,
            "affected": [{"package": {"name": name}, "ranges": ranges}]}
    if severity:
        vuln["database_specific"] = {"severity": severity}
    return vuln


def test_parse_osv_output(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==2.0.0\nrequests==2.19.0\n")
    (tmp_path / "package-lock.json").write_text('{\n  "packages": {\n    "node_modules/lodash": {\n      "version": "4.17.15"\n    }\n  }\n}\n')
    req, lock = str(tmp_path / "requirements.txt"), str(tmp_path / "package-lock.json")
    data = {"results": [
        {"source": {"path": lock, "type": "lockfile"}, "packages": [osv_package("lodash", "4.17.15", "npm", [
            osv_vuln("GHSA-29mw", "CVE-2020-28500", "lodash", ["4.17.21"], severity="MODERATE"),
            osv_vuln("GHSA-r5fr", "CVE-2026-4800", "lodash", ["4.18.0"], severity="HIGH"),
        ], max_severity="8.1")]},
        {"source": {"path": req, "type": "lockfile"}, "packages": [osv_package("flask", "2.0.0", "PyPI", [
            # The GIT range's commit hash must not be read as a version; 2.x has its own fix
            osv_vuln("PYSEC-2023-62", "CVE-2023-30861", "flask", ["2.2.5", "2.3.2"], git_fix="70f906c51ce4"),
            osv_vuln("GHSA-m2qf", "CVE-2023-30861", "flask", ["2.3.2", "2.2.5"]),
        ], max_severity="7.5")]},
        # An indirect dependency OSV-Scanner resolved itself: not written in the file
        {"source": {"path": req, "type": "unknown"}, "packages": [osv_package("urllib3", "1.23.0", "PyPI", [
            osv_vuln("PYSEC-1", "CVE-2019-11236", "urllib3", ["1.24.2"], summary="CRLF injection"),
        ])]},
        {"source": {"path": str(tmp_path / "node_modules/x/package-lock.json")},
         "packages": [osv_package("y", "1.0.0", "npm", [osv_vuln("G", "CVE-1", "y", ["2.0.0"])])]},
    ]}
    findings = parse_osv_output(data, str(tmp_path), [])
    assert [(os.path.basename(f.file), f.line, f.rule, f.severity) for f in findings] == [
        ("package-lock.json", 3, "osv-lodash", "error"),
        ("requirements.txt", 1, "osv-flask", "error"),
        ("requirements.txt", 1, "osv-urllib3", "error"),
    ]
    assert findings[0].message == ("lodash 4.17.15 (npm) has 2 known vulnerabilities: CVE-2020-28500, CVE-2026-4800 "
                                   "(upgrade to 4.18.0 or later)")
    assert findings[1].message.endswith("has 1 known vulnerability: CVE-2023-30861 (upgrade to 2.2.5 or later)")
    assert "(PyPI, indirect dependency)" in findings[2].message and "CRLF injection" in findings[2].message
    assert all(f.category == "dependency" and f.cwe == "CWE-1395" and f.tool == "osv-scanner" for f in findings)


def fake_tool(bin_dir, name, script):
    path = bin_dir / name
    path.write_text("#!/bin/sh\n" + script)
    path.chmod(0o755)


@pytest.fixture
def fake_bin(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    return bin_dir


def test_run_semgrep_arguments_and_errors(tmp_path, fake_bin):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "a.py").write_text("x = 1\n")
    output = json.dumps({"errors": [], "results": [semgrep_result("a.py", 1, "r.x", "WARNING", "", category="best-practice")]})
    fake_tool(fake_bin, "semgrep", f'echo "$@" > "{tmp_path}/args"\necho \'{output}\'\n')
    findings = run_semgrep(str(proj), ["generated/**"], [])
    assert [(f.rule, f.line, f.category) for f in findings] == [("r.x", 1, "lint")]
    args = (tmp_path / "args").read_text()
    for expected in ("--metrics=off", "--config p/default", "--exclude node_modules", "--exclude generated/**", str(proj)):
        assert expected in args

    fake_tool(fake_bin, "semgrep", 'echo \'{"errors":[{"level":"error","message":"Failed to download configuration"}],"results":[]}\'\nexit 2\n')
    with pytest.raises(RuntimeError, match="Failed to download configuration"):
        run_semgrep(str(proj))


def test_run_osv_scanner_exit_codes(tmp_path, fake_bin):
    fake_tool(fake_bin, "osv-scanner", "echo 'No package sources found' >&2\nexit 128\n")
    assert run_osv_scanner(str(tmp_path)) == []
    fake_tool(fake_bin, "osv-scanner", "echo 'connection refused' >&2\nexit 127\n")
    with pytest.raises(RuntimeError, match="exit 127: connection refused"):
        run_osv_scanner(str(tmp_path))
    fake_tool(fake_bin, "osv-scanner", 'echo \'{"results":[]}\'\nexit 0\n')
    assert run_osv_scanner(str(tmp_path)) == []


def test_osv_replaces_pip_audit(tmp_path, fake_bin, monkeypatch):
    (tmp_path / "requirements.txt").write_text("flask==2.0.0\n")
    calls = []
    monkeypatch.setattr(analyzer, "run_pip_audit", lambda *a, **k: calls.append("pip-audit") or [])
    analyzer.analyze(str(tmp_path), "python", "security")
    analyzer.analyze(str(tmp_path), "python", "security", options={"skipDependencyAudit": True})
    assert calls == ["pip-audit"]


def test_tool_status_lists_new_tools(fake_bin):
    fake_tool(fake_bin, "semgrep", "exit 0\n")
    status = analyzer.tool_status(".")
    assert status["semgrep"] is True and "osv_scanner" in status


def test_semgrep_confidence_filter(tmp_path):
    def with_confidence(line, confidence):
        result = semgrep_result("a.py", line, f"r{line}", "WARNING", f"CWE-{line}: x")
        if confidence:
            result["extra"]["metadata"]["confidence"] = confidence
        return result
    data = {"results": [with_confidence(1, "LOW"), with_confidence(2, "MEDIUM"), with_confidence(3, "HIGH"), with_confidence(4, None)]}
    lines = lambda level: [f.line for f in parse_semgrep_output(data, str(tmp_path), [], level)]
    assert lines("low") == [1, 2, 3, 4]
    assert lines("medium") == [2, 3, 4]  # unlabelled rules, e.g. a project's own, are kept
    assert lines("high") == [3, 4]
