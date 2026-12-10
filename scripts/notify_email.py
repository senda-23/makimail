#!/usr/bin/env python3
"""Email the pipeline result. Standard library only.

Runs on the self-hosted runner: the Gmail app password is read from the local secrets folder,
so it is never stored in GitHub (no repository secret, nothing a workflow log could leak).

Usage: notify_email.py --result gate-out/gate-result.json
Context comes from environment variables set by the workflow (BRANCH, COMMIT, AUTHOR, ...).
"""
import argparse
import html
import json
import os
import smtplib
import ssl
import sys
from email.message import EmailMessage
from pathlib import Path

SMTP_HOST, SMTP_PORT = "smtp.gmail.com", 587
SEVERITIES = ("critical", "high", "medium", "low")


def read_env_file(path: Path) -> dict:
    """Minimal .env reader: NAME=value lines, optional surrounding quotes."""
    values = {}
    for line in path.read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            name, value = line.split("=", 1)
            values[name.strip()] = value.strip().strip("\"'")
    return values


def build_message(result: dict | None, context: dict, sender: str, recipient: str) -> EmailMessage:
    # No result file means the gate never finished: report that as a failure
    passed = bool(result and result.get("passed"))
    status = "PASS" if passed else "BLOCKED"
    colour = "#1e8e3e" if passed else "#c0392b"
    branch = context.get("BRANCH", "?")

    def esc(value) -> str:  # branch names and authors are attacker-controllable text
        return html.escape(str(value))

    rows = "".join(
        f"<tr><td>{esc(tool)}</td>" + "".join(f"<td align='right'>{int(c[s])}</td>" for s in SEVERITIES) + "</tr>"
        for tool, c in (result or {}).get("counts", {}).items())
    reasons = [f"{f['tool']}: {f['rule']} ({f['location']})"
               for f in (result or {}).get("findings", []) if f["decision"] == "block"]
    reasons += (result or {}).get("errors", []) if result else ["The gate produced no result."]
    facts = "".join(f"<p style='margin:2px 0'><b>{name}:</b> {esc(context.get(key, '?'))}</p>"
                    for name, key in (("Branch", "BRANCH"), ("Commit", "COMMIT"), ("Author", "AUTHOR")))
    body = f"""<div style="font-family:Arial,sans-serif;max-width:640px">
<h2 style="background:{colour};color:#fff;padding:14px;margin:0">Security gate: {status}</h2>
{facts}
<table border="1" cellpadding="6" style="border-collapse:collapse;margin-top:10px">
<tr><th>Tool</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th></tr>{rows}</table>
{"<h3>Why it is blocked</h3><ul>" + "".join(f"<li>{esc(r)}</li>" for r in reasons[:20]) + "</ul>" if reasons else ""}
<p><a href="{esc(context.get('RUN_URL', ''))}">Open the pipeline run</a></p></div>"""

    message = EmailMessage()
    # Header injection is rejected by EmailMessage; newlines are removed anyway
    message["Subject"] = " ".join(f"[makiMail][CI {status}] {branch}".split())
    message["From"], message["To"] = sender, recipient
    message.set_content(f"Security gate: {status}\nBranch: {branch}\n{context.get('RUN_URL', '')}\n")
    message.add_alternative(body, subtype="html")
    return message


def send(message: EmailMessage, user: str, password: str) -> None:
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30) as smtp:
        smtp.starttls(context=ssl.create_default_context())  # encrypted AND certificate checked
        smtp.login(user, password)
        smtp.send_message(message)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result", type=Path, default=Path("gate-out/gate-result.json"))
    parser.add_argument("--home", type=Path, default=Path.home() / "makimail")
    args = parser.parse_args(argv)

    settings = read_env_file(args.home / ".env")
    password = (args.home / "secrets" / "smtp_password").read_text().strip()
    result = json.loads(args.result.read_text()) if args.result.is_file() else None
    message = build_message(result, dict(os.environ), settings["SMTP_USER"], settings["ALERT_EMAIL_TO"])
    send(message, settings["SMTP_USER"], password)
    print(f"Email sent: {message['Subject']}")  # no address and no password in the logs
    return 0


if __name__ == "__main__":
    sys.exit(main())
