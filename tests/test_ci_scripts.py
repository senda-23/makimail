"""Quality gate (block / warn / pass / allowlist expiry) and email notification."""
import datetime
import json
from pathlib import Path
from unittest import mock

import pytest

from scripts import notify_email, security_gate

TODAY = datetime.date(2026, 12, 10)
EMPTY = {
    "semgrep.json": {"results": []},
    "bandit.json": {"results": []},
    "gitleaks.json": [],
    "trivy-fs.json": {"SchemaVersion": 2},
    "trivy-image.json": {"SchemaVersion": 2},
    "pip-audit.json": {"dependencies": []},
    "zap.json": {"site": []},
}


def semgrep(severity):
    return {"results": [{"check_id": "python.sqli", "path": "app/mail/routes.py", "start": {"line": 7},
                         "extra": {"severity": severity, "message": "SQL injection"}}]}


def trivy(severity, fixed="2.0"):
    return {"SchemaVersion": 2, "Results": [{"Target": "image", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2026-0001", "PkgName": "lib", "InstalledVersion": "1.0",
         "Severity": severity, "FixedVersion": fixed}]}]}


LEAK = [{"RuleID": "generic-api-key", "File": "app/config.py", "StartLine": 3, "Commit": "abc123",
         "Description": "Generic API Key", "Fingerprint": "abc123:app/config.py:generic-api-key:3",
         "Secret": "do-not-copy-me"}]


def run(tmp_path: Path, allowlist=(), failed_jobs=(), **reports):
    for name, content in EMPTY.items():
        override = reports.get(name.removesuffix(".json").replace("-", "_"), content)
        if override is not None:  # None = the scanner produced no report
            (tmp_path / name).write_text(json.dumps(override))
    policy = tmp_path / "policy.yml"
    policy.write_text(json.dumps({"allowlist": list(allowlist)}))  # JSON is valid YAML
    return security_gate.evaluate(tmp_path, policy, today=TODAY, failed_jobs=failed_jobs)


def entry(**changes):
    return {"tool": "semgrep", "id": "python.sqli", "reason": "test", "expires": "2027-01-01"} | changes


def test_pass_when_clean(tmp_path):
    assert run(tmp_path)["passed"]


@pytest.mark.parametrize("reports", [
    {"semgrep": semgrep("ERROR")},
    {"gitleaks": LEAK},
    {"trivy_image": trivy("CRITICAL")},
    {"bandit": {"results": [{"issue_severity": "HIGH", "issue_confidence": "MEDIUM", "test_id": "B602",
                             "filename": "x.py", "line_number": 1, "issue_text": "shell"}]}},
    {"zap": {"site": [{"@name": "s", "alerts": [{"riskcode": "3", "pluginid": "40018", "alert": "SQLi"}]}]}},
])
def test_block(tmp_path, reports):
    assert not run(tmp_path, **reports)["passed"]


@pytest.mark.parametrize("reports", [
    {"semgrep": semgrep("WARNING")},
    {"trivy_image": trivy("HIGH")},
    {"trivy_image": trivy("CRITICAL", fixed="")},  # no fix available: warn only
    {"zap": {"site": [{"alerts": [{"riskcode": "2", "pluginid": "10038", "alert": "CSP"}]}]}},
])
def test_warn_does_not_block(tmp_path, reports):
    result = run(tmp_path, **reports)
    assert result["passed"] and [f["decision"] for f in result["findings"]] == ["warn"]


def test_pip_audit_borrows_severity_from_trivy(tmp_path):
    audit = {"dependencies": [{"name": "lib", "version": "1.0", "vulns": [
        {"id": "GHSA-x", "aliases": ["CVE-2026-0001"], "fix_versions": ["2.0"]}]}]}
    result = run(tmp_path, trivy_fs=trivy("CRITICAL"), pip_audit=audit)
    assert [f["decision"] for f in result["findings"] if f["tool"] == "pip-audit"] == ["block"]


def test_missing_report_fails_closed(tmp_path):
    result = run(tmp_path, zap=None)
    assert not result["passed"] and "zap" in result["errors"][0]


def test_failed_job_blocks(tmp_path):
    assert not run(tmp_path, failed_jobs=["test"])["passed"]


def test_allowlist_valid_entry(tmp_path):
    result = run(tmp_path, allowlist=[entry()], semgrep=semgrep("ERROR"))
    assert result["passed"] and result["findings"][0]["decision"] == "allowed"


def test_allowlist_expired_entry_blocks(tmp_path):
    result = run(tmp_path, allowlist=[entry(expires="2026-12-09")])  # even with nothing to hide
    assert not result["passed"] and "expired" in result["errors"][0]


def test_allowlist_needs_a_reason(tmp_path):
    assert not run(tmp_path, allowlist=[entry(reason="")])["passed"]


def test_secret_never_copied_and_metrics_format(tmp_path):
    result = run(tmp_path, gitleaks=LEAK)
    assert "do-not-copy-me" not in json.dumps(result)
    text = security_gate.metrics_text(result, "42")
    assert 'makimail_ci_findings{tool="gitleaks",severity="critical",run_id="42"} 1' in text
    assert 'makimail_ci_gate_status{run_id="42"} 0' in text


def test_notify_sends_over_starttls(tmp_path, capsys, monkeypatch):
    (tmp_path / "secrets").mkdir()
    (tmp_path / "secrets" / "smtp_password").write_text("app-password")
    (tmp_path / ".env").write_text("SMTP_USER=a@example.com\nALERT_EMAIL_TO=b@example.com\n")
    monkeypatch.setenv("BRANCH", "<script>")
    result_file = tmp_path / "gate-result.json"
    result_file.write_text(json.dumps(run(tmp_path, gitleaks=LEAK)))
    with mock.patch.object(notify_email.smtplib, "SMTP") as smtp_class:
        assert notify_email.main(["--result", str(result_file), "--home", str(tmp_path)]) == 0
    smtp = smtp_class.return_value.__enter__.return_value
    assert smtp.method_calls[0][0] == "starttls"  # encryption before the password is sent
    smtp.login.assert_called_once_with("a@example.com", "app-password")
    message = smtp.send_message.call_args.args[0]
    page = message.get_body(("html",)).get_content()
    assert "CI BLOCKED" in message["Subject"] and "#c0392b" in page and "&lt;script&gt;" in page
    assert "app-password" not in capsys.readouterr().out
