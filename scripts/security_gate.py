#!/usr/bin/env python3
"""Quality gate: read every scanner report, apply security-policy.yml, decide pass or fail.

Exit code 0 = pass (warnings allowed), 1 = blocked.
A missing or unreadable report blocks too ("fail closed"): a scanner that crashed must never
look like a scanner that found nothing.

Usage: security_gate.py --reports reports/ [--policy security-policy.yml] [--out gate-out/]
"""
import argparse
import base64
import datetime
import json
import os
import sys
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import yaml

SEVERITIES = ("critical", "high", "medium", "low")


@dataclass
class Finding:
    tool: str
    severity: str  # critical | high | medium | low
    kind: str  # sast | secret | cve | misconfig | dast
    rule: str  # rule id or CVE id (what an allowlist entry refers to)
    location: str
    title: str
    fixable: bool = False
    aliases: tuple = ()
    decision: str = "info"  # block | warn | info | allowed


# ---------------------------------------------------------------- one parser per tool

def parse_semgrep(data):
    levels = {"CRITICAL": "critical", "ERROR": "high", "HIGH": "high", "WARNING": "medium", "MEDIUM": "medium"}
    for r in data["results"]:
        yield Finding("semgrep", levels.get(r["extra"]["severity"], "low"), "sast", r["check_id"],
                      f"{r['path']}:{r['start']['line']}", r["extra"]["message"][:200])


def parse_bandit(data):
    for r in data["results"]:
        severity = r["issue_severity"].lower()
        # A HIGH that Bandit itself is unsure about is reported but does not block
        if severity == "high" and r["issue_confidence"] == "LOW":
            severity = "medium"
        yield Finding("bandit", severity if severity in SEVERITIES else "low", "sast", r["test_id"],
                      f"{r['filename']}:{r['line_number']}", r["issue_text"][:200])


def parse_gitleaks(data):
    for r in data:
        # The matched secret itself is never copied into the gate output
        yield Finding("gitleaks", "critical", "secret", r["RuleID"], f"{r['File']}:{r['StartLine']}",
                      f"{r['Description'][:150]} (commit {r['Commit'][:8]})", aliases=(r["Fingerprint"],))


def parse_trivy(data, tool):
    for result in data.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            severity = v.get("Severity", "").lower()
            yield Finding(tool, severity if severity in SEVERITIES else "low", "cve", v["VulnerabilityID"],
                          f"{v['PkgName']} {v.get('InstalledVersion', '')}",
                          (v.get("Title") or "")[:200], fixable=bool(v.get("FixedVersion")))
        for m in result.get("Misconfigurations") or []:
            severity = m.get("Severity", "").lower()
            yield Finding(tool, severity if severity in SEVERITIES else "low", "misconfig", m["ID"],
                          result.get("Target", ""), m.get("Title", "")[:200])


def parse_pip_audit(data, severity_by_cve):
    """pip-audit gives no severity: borrow it from Trivy for the same CVE, else assume high."""
    for dep in data["dependencies"]:
        for v in dep.get("vulns", []):
            ids = (v["id"], *v.get("aliases", []))
            severity = next((severity_by_cve[i] for i in ids if i in severity_by_cve), "high")
            yield Finding("pip-audit", severity, "cve", v["id"], f"{dep['name']} {dep['version']}",
                          v.get("description", "")[:200], fixable=bool(v.get("fix_versions")), aliases=ids[1:])


def parse_zap(data):
    levels = {"3": "high", "2": "medium", "1": "low"}
    for site in data["site"]:
        for a in site.get("alerts", []):
            if a["riskcode"] in levels:  # 0 = informational
                yield Finding("zap", levels[a["riskcode"]], "dast", a["pluginid"], site.get("@name", ""), a["alert"])


# tool -> report file name
REPORTS = {
    "semgrep": "semgrep.json",
    "bandit": "bandit.json",
    "gitleaks": "gitleaks.json",
    "trivy-fs": "trivy-fs.json",
    "trivy-image": "trivy-image.json",
    "pip-audit": "pip-audit.json",
    "zap": "zap.json",
}


def load_findings(reports: Path):
    findings, errors, severity_by_cve = [], [], {}
    for tool, filename in REPORTS.items():  # trivy comes before pip-audit on purpose
        try:
            data = json.loads((reports / filename).read_text())
            if tool.startswith("trivy"):
                if "SchemaVersion" not in data:
                    raise ValueError("not a Trivy report")
                parsed = list(parse_trivy(data, tool))
                severity_by_cve.update({f.rule: f.severity for f in parsed if f.kind == "cve"})
            elif tool == "pip-audit":
                parsed = list(parse_pip_audit(data, severity_by_cve))
            else:
                parsed = list({"semgrep": parse_semgrep, "bandit": parse_bandit,
                               "gitleaks": parse_gitleaks, "zap": parse_zap}[tool](data))
            findings += parsed
        except (OSError, ValueError, KeyError, TypeError) as exc:
            errors.append(f"{tool}: report {filename} missing or unreadable ({type(exc).__name__})")
    return findings, errors


# ---------------------------------------------------------------- policy

def decide(f: Finding) -> str:
    """The blocking policy, documented rule by rule in docs/security-policy.md."""
    if f.kind == "secret":
        return "block"
    if f.kind == "sast":
        return {"critical": "block", "high": "block", "medium": "warn"}.get(f.severity, "info")
    if f.kind == "dast":
        return {"critical": "block", "high": "block", "medium": "warn"}.get(f.severity, "info")
    if f.kind == "cve":
        if f.severity == "critical" and f.fixable:
            return "block"
        return "warn" if f.severity in ("critical", "high") else "info"
    return "warn"  # misconfiguration


def load_allowlist(policy: Path, today: datetime.date):
    """Return (active entries, errors). An incomplete or expired entry is itself an error."""
    active, errors = [], []
    for entry in (yaml.safe_load(policy.read_text()) or {}).get("allowlist") or []:
        missing = [k for k in ("tool", "id", "reason", "expires") if not entry.get(k)]
        if missing:
            errors.append(f"allowlist entry {entry.get('id', '?')}: missing {', '.join(missing)}")
            continue
        try:
            expires = datetime.date.fromisoformat(str(entry["expires"]))
        except ValueError:
            errors.append(f"allowlist entry {entry['id']}: expiry date must be YYYY-MM-DD")
            continue
        if expires < today:
            errors.append(f"allowlist entry {entry['id']} expired on {expires}: fix it or review it")
            continue
        active.append(entry)
    return active, errors


def allowed(f: Finding, entries) -> bool:
    return any(e["tool"] == f.tool and e["id"] in (f.rule, *f.aliases)
               and f.location.startswith(e.get("path", "")) for e in entries)


# ---------------------------------------------------------------- output

def count(findings):
    table = {tool: dict.fromkeys(SEVERITIES, 0) for tool in REPORTS}
    for f in findings:
        if f.decision != "allowed":
            table[f.tool][f.severity] += 1
    return table


def summary_markdown(result) -> str:
    lines = [f"## Security gate: {'✅ PASS' if result['passed'] else '❌ BLOCKED'}", "",
             "| Tool | Critical | High | Medium | Low | Blocking |", "|---|---:|---:|---:|---:|---:|"]
    for tool, c in result["counts"].items():
        blocking = sum(f["tool"] == tool and f["decision"] == "block" for f in result["findings"])
        lines.append(f"| {tool} | {c['critical']} | {c['high']} | {c['medium']} | {c['low']} | {blocking} |")
    for title, decision in (("Blocking findings", "block"), ("Allowlisted findings", "allowed")):
        rows = [f for f in result["findings"] if f["decision"] == decision]
        if rows:
            lines += ["", f"### {title}", ""]
            lines += [f"- **{f['tool']}** `{f['rule']}` at `{f['location']}`: {' '.join(f['title'].split())}"
                      for f in rows]
    if result["errors"]:
        lines += ["", "### Gate errors (blocking)", ""] + [f"- {e}" for e in result["errors"]]
    warnings = sum(f["decision"] == "warn" for f in result["findings"])
    lines += ["", f"Warnings (not blocking): {warnings}"]
    return "\n".join(lines) + "\n"


def terminal_table(result) -> str:
    rows = [f"{'TOOL':<12}{'CRIT':>6}{'HIGH':>6}{'MED':>6}{'LOW':>6}"]
    rows += [f"{tool:<12}" + "".join(f"{c[s]:>6}" for s in SEVERITIES) for tool, c in result["counts"].items()]
    rows += [f"BLOCK  {f['tool']:<10} {f['rule']}  {f['location']}"
             for f in result["findings"] if f["decision"] == "block"]
    rows += [f"ERROR  {e}" for e in result["errors"]]
    rows.append(f"GATE: {'PASS' if result['passed'] else 'BLOCKED'}")
    return "\n".join(rows)


def metrics_text(result, run_id: str) -> str:
    """Prometheus text format, pushed to the Pushgateway."""
    run = f'run_id="{run_id}"'
    lines = ["# TYPE makimail_ci_findings gauge"]
    lines += [f'makimail_ci_findings{{tool="{tool}",severity="{s}",{run}}} {c[s]}'
              for tool, c in result["counts"].items() for s in SEVERITIES]
    lines += ["# TYPE makimail_ci_gate_status gauge",
              f"makimail_ci_gate_status{{{run}}} {int(result['passed'])}",
              "# TYPE makimail_ci_last_run_timestamp_seconds gauge",
              f"makimail_ci_last_run_timestamp_seconds{{{run}}} {int(time.time())}"]
    return "\n".join(lines) + "\n"


def push_metrics(url: str, repo: str, branch: str, body: str) -> None:
    """One group per repo+branch: each run REPLACES the previous one (PUT), so old runs vanish."""
    b64 = lambda value: base64.urlsafe_b64encode(value.encode()).decode()  # values contain "/"
    target = f"{url.rstrip('/')}/metrics/job/makimail_ci/repo@base64/{b64(repo)}/branch@base64/{b64(branch)}"
    request = urllib.request.Request(target, data=body.encode(), method="PUT")
    urllib.request.urlopen(request, timeout=10).close()  # nosec B310 - fixed http URL from our workflow


def evaluate(reports: Path, policy: Path, today=None, failed_jobs=()):
    findings, errors = load_findings(reports)
    entries, policy_errors = load_allowlist(policy, today or datetime.date.today())
    errors += policy_errors + [f"pipeline job '{job}' did not succeed" for job in failed_jobs]
    for f in findings:
        f.decision = "allowed" if allowed(f, entries) else decide(f)
    return {
        "passed": not errors and not any(f.decision == "block" for f in findings),
        "counts": count(findings),
        "errors": errors,
        "findings": [vars(f) for f in findings],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports", type=Path, default=Path("reports"))
    parser.add_argument("--policy", type=Path, default=Path("security-policy.yml"))
    parser.add_argument("--out", type=Path, default=Path("gate-out"))
    args = parser.parse_args(argv)

    # NEEDS is the workflow's "toJSON(needs)": results of the jobs the gate depends on
    needs = json.loads(os.environ.get("NEEDS") or "{}")
    failed = [job for job, info in needs.items() if info.get("result") != "success"]
    result = evaluate(args.reports, args.policy, failed_jobs=failed)

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "gate-result.json").write_text(json.dumps(result, indent=1))
    (args.out / "gate-summary.md").write_text(summary_markdown(result))
    print(terminal_table(result))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as handle:
            handle.write(summary_markdown(result))
    if os.environ.get("PUSHGATEWAY_URL"):
        try:
            push_metrics(os.environ["PUSHGATEWAY_URL"], os.environ.get("REPO", "local"),
                         os.environ.get("BRANCH", "local"), metrics_text(result, os.environ.get("RUN_ID", "0")))
        except OSError as exc:  # monitoring being down must not change the security decision
            print(f"WARNING: could not push metrics ({exc})")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
