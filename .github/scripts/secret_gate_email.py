#!/usr/bin/env python3
"""
Layer Security — email alerter for the GitHub Actions secret gate.

Reads the gitleaks JSON report produced by secret-gate.yml and:
  1. Writes a redacted findings summary to the Actions run page
     (the "Summary" tab), and
  2. Emails the security owner the exact details of every finding:
     rule, severity, file, line, commit, author, date, and a REDACTED
     preview of the secret. The full secret is never sent — email is
     itself not a safe channel for secrets.

Configuration comes from GitHub Actions secrets (passed as env vars):
  SMTP_USERNAME    login for the mail server (e.g. alerts@company.com)
  SMTP_PASSWORD    password — for Gmail/Google Workspace use an App Password
  ALERT_EMAIL_TO   recipient(s), comma-separated
  SMTP_HOST        optional, default smtp.gmail.com
  SMTP_PORT        optional, default 587 (STARTTLS); use 465 for SSL

Uses only the Python standard library. If email is not configured, the
script prints a warning and exits 0 — the workflow still blocks the change
either way; email is the notification, not the enforcement.
"""

import html
import json
import os
import smtplib
import ssl
import sys
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

# Keep in sync with scripts/generate-report.py in the Layer_Security toolkit.
CRITICAL_MARKERS = (
    "aws", "gcp", "google", "azure", "github", "gitlab", "bitbucket",
    "private-key", "private_key", "age-secret", "pkcs",
    "stripe", "square", "paypal", "plaid", "coinbase", "binance",
    "slack", "discord", "telegram", "twilio", "sendgrid", "mailgun",
    "mailchimp", "postmark", "sendinblue",
    "openai", "anthropic", "huggingface", "cohere", "replicate", "groq",
    "digitalocean", "heroku", "netlify", "vercel", "fly-io", "railway",
    "cloudflare", "fastly", "linode", "vultr", "alibaba", "tencent",
    "npm", "pypi", "rubygems", "nuget", "dockerhub", "docker-hub",
    "hashicorp", "vault", "terraform", "pulumi",
    "databricks", "snowflake", "mongodb", "planetscale", "supabase",
    "shopify", "atlassian", "jira", "confluence", "datadog", "newrelic",
    "new-relic", "sentry", "pagerduty", "grafana", "kubernetes", "kubeconfig",
    "okta", "auth0", "onelogin", "duo",
    "facebook", "meta", "linkedin", "x-token", "twitter",
    "connection-string", "dotenv-file",
    # policy violations = always critical
    "self-approval", "protected-file", "unauthorized-approval",
)


def severity_of(rule_id: str) -> str:
    rid = (rule_id or "").lower()
    return "CRITICAL" if any(m in rid for m in CRITICAL_MARKERS) else "HIGH"


def redact(secret: str) -> str:
    """Never put a usable secret in an email. Always masks positionally and
    never trusts the content itself (a real secret could look 'pre-redacted').
    Masking an already-redacted gitleaks value like 'ghp_wW...' is harmless.
    Keep in sync with scripts/generate-report.py."""
    if not secret:
        return "(entire file flagged)"
    secret = " ".join(secret.split())  # collapse newlines/whitespace
    n = len(secret)
    keep = 4 if n > 12 else n // 3  # short secrets reveal at most a third
    return secret[:keep] + "*" * min(n - keep, 24)


def gh(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def _clean(f: dict) -> dict:
    """Coerce one finding to safe display types — a corrupted report must
    degrade the email, never crash it."""
    out = {}
    for k, default in (
        ("RuleID", "unknown-rule"), ("Description", "n/a"), ("File", "n/a"),
        ("Author", "n/a"), ("Email", "n/a"), ("Date", "n/a"),
        ("Secret", ""), ("Commit", ""), ("Fingerprint", ""),
    ):
        v = f.get(k)
        out[k] = str(v) if v not in (None, "") else default
    try:
        sl = int(f.get("StartLine"))
        out["StartLine"] = sl if sl > 0 else None
    except (TypeError, ValueError):
        out["StartLine"] = None
    return out


def main() -> int:
    # The gate's enforcement is the workflow's "Block the change" step — this
    # script must never be the reason the run fails, so any unexpected error
    # becomes a warning instead of a crash.
    try:
        return _main()
    except Exception as e:  # noqa: BLE001
        print(f"::warning::Secret Gate: email alerter hit an unexpected error "
              f"({e}). The change is still blocked.")
        return 0


def _main() -> int:
    report_path = sys.argv[1] if len(sys.argv) > 1 else "gitleaks-report.json"
    raw = Path(report_path).read_text() if Path(report_path).exists() else "[]"
    try:
        findings = json.loads(raw or "[]")
    except json.JSONDecodeError:
        print("::warning::secret_gate_email: report file was not valid JSON")
        findings = []
    if not isinstance(findings, list):
        print("::warning::secret_gate_email: report was not a list of findings")
        findings = []
    findings = [_clean(f) for f in findings if isinstance(f, dict)]

    if not findings:
        print("No findings in report — nothing to email.")
        return 0

    for f in findings:
        f["_severity"] = severity_of(f.get("RuleID", ""))
    findings.sort(key=lambda f: f["_severity"] != "CRITICAL")
    n_crit = sum(1 for f in findings if f["_severity"] == "CRITICAL")
    n_high = len(findings) - n_crit

    # ---- context about where this happened -------------------------------
    server = gh("GITHUB_SERVER_URL", "https://github.com")
    repo = gh("GITHUB_REPOSITORY", "unknown/unknown")
    actor = gh("GITHUB_ACTOR", "unknown")
    event = gh("EVENT_NAME") or gh("GITHUB_EVENT_NAME", "push")
    branch = gh("BRANCH_NAME") or gh("GITHUB_HEAD_REF") or gh("GITHUB_REF_NAME", "unknown")
    default_branch = gh("DEFAULT_BRANCH", "main")
    scan_kind = gh("SCAN_KIND", "incoming")
    approved = gh("GATE_APPROVED").lower() == "true"
    approver = gh("APPROVER", "unknown")
    hist_since = gh("HISTORY_SINCE")
    hist_until = gh("HISTORY_UNTIL")
    run_url = f"{server}/{repo}/actions/runs/{gh('GITHUB_RUN_ID', '0')}"
    pr_number = gh("PR_NUMBER")
    if scan_kind == "history":
        where = "full-history audit (manager-run)"
    elif pr_number:
        where = f"pull request #{pr_number}"
    else:
        where = f"push to branch '{branch}'"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    # One-paragraph "where things stand right now", mirroring the issue alert.
    if approved:
        situation = (
            f"A SECURITY OWNER APPROVED AN EXCEPTION: {approver} added the "
            f"manager-only 'gate-approved' label to pull request "
            f"#{pr_number or '?'}, so the gate let this exact PR state through "
            f"ONCE. The label was consumed, nothing was added to "
            f".gitleaksignore, and any new push is checked again. The findings "
            f"below were waved through — this email is the audit record. If "
            f"you did NOT intend this, undo the merge and rotate anything real.")
    elif scan_kind == "history":
        window = ""
        if hist_since or hist_until:
            window = (f" (window scanned: {hist_since or 'the beginning'} → "
                      f"{hist_until or 'today'})")
        situation = (
            f"Caught by the FULL-HISTORY AUDIT you started{window}: these secrets "
            "already live in the repository's permanent git history (possibly "
            "in old commits, deleted files, merged branches or open PRs). "
            "Nothing was blocked and nothing was changed — this audit only "
            "notifies you. The only real fix is ROTATION.")
    elif event == "push" and branch == default_branch:
        situation = (
            f"Caught by the server gate AFTER a direct push to '{default_branch}': "
            f"the push had already completed, so the secret is now in the default "
            f"branch's history. There was nothing left to block — ROTATE "
            f"IMMEDIATELY, then clean up the code.")
    elif event not in ("push", "pull_request"):
        # Manual workflow_dispatch (or any non-push/non-PR trigger): this scan
        # looked at commits already on GitHub — nothing is being blocked.
        situation = (
            f"Caught by a MANUAL scan (event: {event or 'manual run'}): the scan "
            f"looked at commits already in the repository, so these secrets are "
            f"on GitHub right now. Nothing was blocked by this run — ROTATE each "
            f"secret at its provider, then remove it from the code.")
    else:
        situation = (
            f"Caught by the server gate on branch '{branch}': the branch HAS "
            f"already been pushed to GitHub (the secret is visible to anyone who "
            f"can read the repo — rotate it anyway), but it is NOT in "
            f"'{default_branch}': the merge is BLOCKED. The developer saw only a "
            f"generic 'blocked' message — details are only in this email.")

    def file_link(f: dict) -> str:
        commit, path = f.get("Commit"), f.get("File", "")
        if not commit or not path:
            return ""
        return f"{server}/{repo}/blob/{commit}/{path}#L{f.get('StartLine') or 1}"

    # ---- plain-text body ---------------------------------------------------
    lines = [
        ("SECURITY RECORD — a manager-approved exception passed the gate."
         if approved else
         "SECURITY ALERT — Layer Security blocked code containing secrets."),
        "",
        f"Repository : {repo}",
        f"Where      : {where}",
        f"Pushed by  : {actor}  (GitHub username)",
        f"Detected   : {now}",
        f"Findings   : {n_crit} CRITICAL, {n_high} HIGH",
        f"CI run     : {run_url}",
        "",
        "WHERE THINGS STAND RIGHT NOW",
        situation,
        "",
        "Details of every finding follow. Secrets are shown redacted on",
        "purpose — the full values are visible only in the code itself.",
        "",
        "=" * 66,
    ]
    for i, f in enumerate(findings, 1):
        link = file_link(f)
        lines += [
            f"{i}. [{f['_severity']}] {f.get('RuleID', 'unknown-rule')}",
            f"   What      : {f.get('Description', 'n/a')}",
            f"   File      : {f.get('File', 'n/a')}, line {f.get('StartLine') or '?'}",
            f"   Secret    : {redact(f.get('Secret', ''))}",
            f"   Commit    : {(f.get('Commit') or 'n/a')[:12]}",
            f"   Author    : {f.get('Author', 'n/a')} <{f.get('Email', 'n/a')}>",
            f"   When      : {f.get('Date', 'n/a')}",
        ]
        if link:
            lines.append(f"   View      : {link}")
        if f.get("Fingerprint"):
            lines.append(f"   Fingerprint: {f['Fingerprint']}")
        lines.append("-" * 66)
    lines += [
        "",
        "WHAT TO DO NOW",
        "1. Treat every secret above as compromised. Rotate it at the",
        "   provider (create a new key, revoke the old one) — even though",
        "   the push was blocked, it existed in a commit on someone's",
        "   machine and may have been pushed elsewhere.",
        "2. Ask the developer to move the secret into an environment",
        "   variable / .env file (gitignored) and push a clean commit.",
        "3. The branch stays blocked until a clean push passes the gate.",
        "",
        "— Layer Security (automated secret gate)",
    ]
    text_body = "\n".join(lines)

    # ---- HTML body ---------------------------------------------------------
    rows = []
    for i, f in enumerate(findings, 1):
        sev = f["_severity"]
        color = "#c0392b" if sev == "CRITICAL" else "#e67e22"
        link = file_link(f)
        loc = f"{html.escape(f.get('File', 'n/a'))}:{f.get('StartLine') or '?'}"
        if link:
            loc = f'<a href="{html.escape(link)}">{loc}</a>'
        rows.append(
            f"<tr>"
            f"<td>{i}</td>"
            f'<td style="color:{color};font-weight:bold">{sev}</td>'
            f"<td>{html.escape(f.get('RuleID', ''))}<br>"
            f"<small>{html.escape(f.get('Description', ''))}</small></td>"
            f"<td>{loc}</td>"
            f"<td><code>{html.escape(redact(f.get('Secret', ''))[:44])}</code></td>"
            f"<td>{html.escape(f.get('Author', 'n/a'))}<br>"
            f"<small><code>{html.escape((f.get('Commit') or 'n/a')[:12])}</code></small></td>"
            f"</tr>"
        )
    html_body = f"""
<div style="font-family:Arial,Helvetica,sans-serif;max-width:860px">
  <h2 style="color:#c0392b">🚨 Secret blocked before entering {html.escape(repo)}</h2>
  <p><b>{n_crit} CRITICAL</b> and <b>{n_high} HIGH</b> finding(s) in {html.escape(where)}
     by <b>{html.escape(actor)}</b> — {now}.
     <a href="{html.escape(run_url)}">Open the CI run</a>.</p>
  <p style="background:#fdf3e7;border-left:4px solid #e67e22;padding:8px 12px">
     <b>Where things stand right now:</b> {html.escape(situation)}</p>
  <table border="1" cellpadding="6" cellspacing="0" style="border-collapse:collapse;font-size:13px">
    <tr style="background:#f4f4f4">
      <th>#</th><th>Severity</th><th>Problem</th><th>Location</th>
      <th>Secret (redacted)</th><th>Author / commit</th>
    </tr>
    {''.join(rows)}
  </table>
  <h3>What to do now</h3>
  <ol>
    <li><b>Rotate every secret above at its provider</b> (new key, revoke old).
        It existed in a commit on a developer machine, so treat it as exposed.</li>
    <li>Have the developer move it to an environment variable or a
        git-ignored <code>.env</code> file and push a clean commit.</li>
    <li>The branch stays blocked until a clean push passes the gate.</li>
  </ol>
  <p style="color:#777;font-size:12px">— Layer Security, automated secret gate.
     Secrets are redacted in this email on purpose; email is not a safe channel
     for credentials.</p>
</div>"""

    # NOTE: deliberately NO GitHub Actions step-summary here. The run page is
    # visible to everyone who can see the repo — details go ONLY to the email
    # (and to the owners' alert issue). The log stays generic.

    # ---- send the email ----------------------------------------------------
    username = gh("SMTP_USERNAME")
    password = gh("SMTP_PASSWORD")
    to_addrs = [a.strip() for a in gh("ALERT_EMAIL_TO").split(",") if a.strip()]
    host = gh("SMTP_HOST") or "smtp.gmail.com"
    try:
        port = int(gh("SMTP_PORT") or "587")
    except ValueError:
        print(f"::warning::Secret Gate: SMTP_PORT '{gh('SMTP_PORT')}' is not a number — using 587")
        port = 587

    if not (username and password and to_addrs):
        print(
            "::warning::Secret Gate: email alert NOT sent — SMTP_USERNAME, "
            "SMTP_PASSWORD and/or ALERT_EMAIL_TO secrets are not configured "
            "(or this is a pull request from a fork, where secrets are "
            "unavailable). The change is still blocked."
        )
        return 0

    msg = EmailMessage()
    if approved:
        msg["Subject"] = (f"✅ [{repo}] exception approved by {approver} — "
                          f"{where} allowed once")
    elif scan_kind == "history":
        msg["Subject"] = (f"🔎 [{repo}] history scan: {len(findings)} secret(s) "
                          f"in past commits — rotation needed")
    elif event == "push":
        # A push run only alerts — the push has already landed, so "BLOCKED"
        # would be false. Only a pull request's MERGE gets blocked.
        landed = (f"reached {default_branch}" if branch == default_branch
                  else "PUSHED")
        msg["Subject"] = f"🚨 [{repo}] secret {landed} — {n_crit} critical / {n_high} high ({where})"
    else:
        msg["Subject"] = f"🚨 [{repo}] secret BLOCKED — {n_crit} critical / {n_high} high ({where})"
    msg["From"] = username
    msg["To"] = ", ".join(to_addrs)
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    try:
        if port == 465:
            with smtplib.SMTP_SSL(host, port, context=ssl.create_default_context(), timeout=30) as s:
                s.login(username, password)
                s.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=30) as s:
                s.starttls(context=ssl.create_default_context())
                s.login(username, password)
                s.send_message(msg)
        print(f"Alert email sent to: {', '.join(to_addrs)}")
    except Exception as e:  # noqa: BLE001 — report any send failure the same way
        print(f"::warning::Secret Gate: could not send alert email ({e}). "
              f"The change is still blocked. Check the SMTP_* secrets.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
