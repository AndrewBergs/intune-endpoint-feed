#!/usr/bin/env python3
"""Email a failure notice for the endpoint feed workflow.

Standard library only. Settings come from environment variables, which the
workflow fills from repository secrets:

  SMTP_HOST, SMTP_PORT (465 = implicit TLS, anything else = STARTTLS),
  SMTP_USER, SMTP_PASSWORD (both optional, for relays without auth),
  MAIL_FROM, MAIL_TO (comma-separated recipients; kept in a secret so the
  addresses are not published in this public repository).

Optional: RUN_URL (link to the run), TEST_EMAIL ("true" sends a test notice).

Missing settings print a warning and exit 0: the job has already failed and
GitHub's own notification still reaches the repository owner.
"""

from __future__ import annotations

import os
import smtplib
import ssl
import sys
from email.message import EmailMessage
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    env = os.environ
    host = env.get("SMTP_HOST", "").strip()
    sender = env.get("MAIL_FROM", "").strip()
    recipients = [a.strip() for a in env.get("MAIL_TO", "").split(",") if a.strip()]
    if not (host and sender and recipients):
        print("::warning::Email not sent: set the SMTP_HOST, MAIL_FROM and MAIL_TO secrets.")
        return 0

    port = int(env.get("SMTP_PORT", "").strip() or "587")
    user = env.get("SMTP_USER", "").strip()
    password = env.get("SMTP_PASSWORD", "")
    test = env.get("TEST_EMAIL", "").strip().lower() == "true"
    run_url = env.get("RUN_URL", "").strip()

    last_run = ROOT / "output" / "last-run.txt"
    status = last_run.read_text(encoding="utf-8") if last_run.exists() else "(no last-run.txt)"

    msg = EmailMessage()
    msg["Subject"] = ("[intune-endpoint-feed] Test email" if test
                      else "[intune-endpoint-feed] Update failed")
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    lead = ("Test notice, sent on request. No action needed." if test else
            "The daily endpoint feed update failed. Lists keep the previous data "
            "for any failing source until this is fixed.")
    msg.set_content(f"{lead}\n\nRun: {run_url or '(unknown)'}\n\nlast-run.txt:\n{status}")

    context = ssl.create_default_context()
    try:
        if port == 465:
            server = smtplib.SMTP_SSL(host, port, context=context, timeout=30)
        else:
            server = smtplib.SMTP(host, port, timeout=30)
            server.starttls(context=context)
        with server:
            if user:
                server.login(user, password)
            server.send_message(msg)
    except Exception as exc:  # noqa: BLE001 - report and fail this step
        print(f"::error::Email not sent: {type(exc).__name__}: {exc}")
        return 1
    print(f"Email sent to {len(recipients)} recipient(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
