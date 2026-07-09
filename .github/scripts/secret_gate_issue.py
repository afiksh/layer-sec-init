#!/usr/bin/env python3
"""
Layer Security — FREE, no-password alerting for the secret gate.

When the gate finds a problem, this opens a GitHub Issue and @-mentions the
people listed in .github/alert-recipients.txt. GitHub then emails those users
through their normal notifications — so there is NOTHING to configure: no SMTP
server, no password, no API key. It uses the workflow's built-in GITHUB_TOKEN.

WHERE the issue is opened (v3):
  • If SECURITY_ALERTS_REPO (a repo variable, e.g. "user/security-alerts")
    and SECURITY_ALERTS_TOKEN (a fine-grained token that can only open issues
    there) are configured, the alert issue is opened in that PRIVATE central
    repository. Only the people invited to that repo can see it or get
    notified — collaborators of the scanned repo see nothing, and on public
    repos the alert is not publicly visible.
  • Otherwise it falls back to opening the issue in the scanned repo itself
    (the v2 behavior). NOTE: that notifies everyone watching the repo, and on
    a public repo the issue is public.
  • If the central repo is configured but unreachable (bad/expired token),
    this prints a generic warning and does NOT fall back to a public issue —
    privacy first. The change stays blocked either way.

The alert is the ONLY place with details. The developer's terminal and the
Actions log stay generic on purpose ("blocked — the security owner was
notified"): on a public repo the logs are public, and the manager decides who
learns what.

The alert explains, in plain English:
  • WHICH layer caught it — the incoming-change gate (push / pull request)
    or the manager-run full-history scan,
  • WHAT THE SITUATION IS RIGHT NOW — is the secret already on GitHub? on
    which branch? did it reach the default branch? is the merge blocked, or
    did the change already land? was an exception just approved by an owner?
  • exactly WHAT was found (rule, file:line, commit, author, date, redacted
    preview) and what to do about it,
  • and how the MANAGER (and only the manager) can approve an exception —
    permanently via a `.gitleaksignore` fingerprint, or ONCE for a single
    pull request via the `gate-approved` label.

Every occurrence produces an email: the first one opens the issue; repeats of
the same findings add a comment to it (which GitHub also emails), instead of
opening duplicates. A manager approval also lands as a comment on the same
issue — the audit trail stays in one thread.

Recipients file (.github/alert-recipients.txt) is a plain list of GitHub
usernames (the @ is optional), one per line or comma-separated. '#' lines are
comments. These people are BOTH the alert recipients AND the "security
owners" allowed to change the protection files / approve exceptions.

Notes:
 - @-mentions only notify people who can SEE the issue. When alerts go to the
   private central repo, every recipient must be invited to that repo.
 - Fork PRs run with a read-only GITHUB_TOKEN; the central-repo token still
   works there (it is a secret independent of the event), but secrets are not
   passed to fork PR runs by default — the change is still blocked either way.

Uses only the Python standard library. Never the reason a run fails.
"""
import hashlib
import json
import os
import sys
import urllib.request
import urllib.error
from pathlib import Path

# Keep in sync with secret_gate_email.py / generate-report.py.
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

# Synthetic findings injected by the workflow's policy guard (not by gitleaks).
POLICY_RULES = {
    "layer-security-self-approval-attempt":
        "a `gitleaks:allow` self-approval comment was added — only the "
        "security owner may approve exceptions",
    "layer-security-protected-file-change":
        "a protection file (.gitleaksignore / .gitleaks.toml / .github/ / "
        ".githooks/) was modified by someone who is not a security owner",
    "layer-security-unauthorized-approval-label":
        "someone who is NOT a security owner put the manager-only "
        "`gate-approved` label on a pull request — the label was removed and "
        "nothing was approved",
}


def severity_of(rule_id):
    rid = (rule_id or "").lower()
    return "CRITICAL" if any(m in rid for m in CRITICAL_MARKERS) else "HIGH"


def redact(secret):
    if not secret:
        return "(no value — see rule)"
    secret = " ".join(str(secret).split())
    n = len(secret)
    keep = 4 if n > 12 else n // 3
    return secret[:keep] + "*" * min(n - keep, 20)


def gh(name, default=""):
    return os.environ.get(name) or default


def load_recipients():
    # Prefer the TRUSTED list the workflow extracted from the protected
    # default branch (env RECIPIENTS_FILE). Only fall back to the working-tree
    # file when that is not provided (e.g. the history scan, which already runs
    # on the trusted default branch). This stops a pull-request author from
    # blanking alert-recipients.txt to suppress the owner @-mentions.
    p = Path(gh("RECIPIENTS_FILE") or ".github/alert-recipients.txt")
    names = []
    if p.exists():
        for line in p.read_text().splitlines():
            line = line.split("#", 1)[0]
            for tok in line.replace(",", " ").split():
                tok = tok.strip().lstrip("@")
                if tok:
                    names.append(tok)
    seen, out = set(), []
    for n in names:
        if n.lower() not in seen:
            seen.add(n.lower()); out.append(n)
    return out


def api(method, url, token, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": "layer-security-secret-gate",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def situation_section(ctx, findings):
    """The 'what is happening RIGHT NOW' explanation — the heart of the email."""
    kind = ctx["kind"]
    event = ctx["event"]
    branch = ctx["branch"]
    default_branch = ctx["default_branch"]
    pr = ctx["pr"]
    actor = ctx["actor"]

    secret_findings = [f for f in findings if f.get("RuleID") not in POLICY_RULES]
    policy_findings = [f for f in findings if f.get("RuleID") in POLICY_RULES]

    lines = ["## 📍 Where this was caught, and where things stand right now", ""]

    if ctx.get("approved"):
        lines += [
            f"**✅ A security owner approved an exception.** "
            f"@{ctx['approver']} added the manager-only `gate-approved` label "
            f"to pull request **#{pr}**, so the gate let this exact state of "
            f"the pull request through **once**.",
            "",
            "**What that means:**",
            "- The label was **consumed** (removed automatically) — it cannot "
            "be reused.",
            "- Any **new push** to this pull request is checked again from "
            "scratch; the approval does not carry over.",
            "- Nothing was added to `.gitleaksignore` — the same finding "
            "anywhere else (or here again later) will be **blocked again**.",
            "- The findings that were waved through are listed below. "
            "**This issue is the permanent audit record of the approval.**",
            "- If you did NOT intend this, remove the merged change, rotate "
            "anything real, and review who has owner rights in "
            "`.github/alert-recipients.txt`.",
        ]
        return "\n".join(lines)

    if kind == "history":
        dates = sorted(f.get("Date") or "" for f in secret_findings if f.get("Date"))
        since = f" The oldest one has been exposed since **{dates[0][:10]}**." if dates and dates[0] else ""
        window = ""
        if ctx.get("hist_since") or ctx.get("hist_until"):
            window = (f" (window scanned: **{ctx.get('hist_since') or 'the beginning'}"
                      f"** → **{ctx.get('hist_until') or 'today'}**)")
        lines += [
            "**Caught by:** the *full-history audit* (started by a manager) — "
            "it walks every commit ever made on every branch of this "
            f"repository{window}.",
            "",
            "**The situation right now:**",
            f"- These secrets are **already on GitHub**, inside the repository's "
            f"permanent git history.{since}",
            "- They may sit in **old commits, deleted files, merged branches or "
            "open pull requests** — even if today's files look clean. Deleting "
            "a file never removes it from history.",
            "- **Nothing was blocked and nothing was changed** — this audit "
            "only *notifies*. These problems predate the gate, so there was no "
            "incoming change to stop. The only real fix is to **rotate** every "
            "secret below (issue a new one at the provider, revoke the old).",
        ]
    else:
        on_default = (event == "push" and branch == default_branch)
        if event == "pull_request":
            where_line = (f"the *server-side gate* while checking **pull request "
                          f"#{pr}** (branch `{branch}`, opened/updated by @{actor}).")
        elif on_default:
            where_line = (f"the *server-side gate* after a **direct push to "
                          f"`{default_branch}`** by @{actor}.")
        elif event == "push":
            where_line = (f"the *server-side gate* after a **push to branch "
                          f"`{branch}`** by @{actor}.")
        else:
            where_line = f"the *server-side gate* (event: `{event or 'manual run'}`)."
        lines += [f"**Caught by:** {where_line}", "", "**The situation right now:**"]

        if secret_findings:
            if event not in ("push", "pull_request"):
                lines += [
                    "- The scan covered this repository's commits and found the "
                    "secrets listed below — they are **on GitHub right now**.",
                    "- Treat every one as exposed: **rotate** it at the provider, "
                    "then remove it from the code.",
                ]
            elif on_default:
                lines += [
                    f"- 🔥 **Worst case:** the push had already completed when the "
                    f"scan ran, so the secret is now **inside `{default_branch}`'s "
                    f"permanent history**. There was nothing left to block.",
                    "- **Rotate immediately** — treat the secret as fully exposed. "
                    "Then remove it from the code in a follow-up commit (rotation "
                    "is what makes you safe; the removal is just hygiene).",
                    f"- Consider enabling branch protection so pushes to "
                    f"`{default_branch}` must go through a pull request + this gate.",
                ]
            else:
                lines += [
                    f"- The branch `{branch}` **has already been pushed to GitHub** "
                    f"— the secret is visible right now to anyone who can read this "
                    f"repository (on a public repo: to everyone). A blocked *merge* "
                    f"does not un-publish the *push*, so **rotate the secret anyway**.",
                    f"- It is **NOT in `{default_branch}`**"
                    + (f" — pull request #{pr} is **BLOCKED** and cannot be merged "
                       f"while this stands." if pr else
                       " — and any pull request from this branch will be blocked."),
                    "- The developer's terminal and the build log show only a "
                    "generic \"blocked\" message. **This alert is the only place "
                    "with the details** — you decide who learns what.",
                ]
        if policy_findings:
            lines += ["",
                      "**⚠️ Policy violation in this change:**"]
            for f in policy_findings:
                lines.append(f"- `{f.get('File','?')}` (line {f.get('StartLine','?')}): "
                             f"{POLICY_RULES.get(f.get('RuleID'), f.get('RuleID'))}. "
                             f"The change is blocked; if this was legitimate, a "
                             f"security owner must make (or re-make) this change "
                             f"themselves.")
    return "\n".join(lines)


def findings_table(findings, ctx, server, repo):
    caught_by = ("full-history scan" if ctx["kind"] == "history"
                 else "incoming-change scan")

    def flink(f):
        commit, path = f.get("Commit"), f.get("File", "")
        if not commit or not path:
            return path or "n/a"
        line = f.get("StartLine") or 1
        return f"[{path}:{line}]({server}/{repo}/blob/{commit}/{path}#L{line})"

    rows = ["| # | Severity | Rule | Where | Commit | Author | Date | Secret (redacted) | Caught by |",
            "|---|---|---|---|---|---|---|---|---|"]
    for i, f in enumerate(findings, 1):
        rows.append("| {i} | {sv} | `{rule}` | {loc} | `{c}` | {a} | {d} | `{sec}` | {cb} |".format(
            i=i, sv=f.get("_sev"),
            rule=(f.get("RuleID") or "").replace("|", "/"),
            loc=flink(f), c=(f.get("Commit") or "n/a")[:10],
            a=(f.get("Author") or "n/a").replace("|", "/"),
            d=(f.get("Date") or "n/a")[:10],
            sec=redact(f.get("Secret", "")) if f.get("RuleID") not in POLICY_RULES
                else "(policy violation)",
            cb=caught_by))
    return "\n".join(rows)


def manager_section(findings, ctx):
    fps = [str(f.get("Fingerprint")) for f in findings
           if f.get("Fingerprint") and f.get("RuleID") not in POLICY_RULES]
    if not fps:
        return ""
    once = ""
    if ctx.get("pr") and not ctx.get("approved"):
        once = (
            "**Option B — allow it ONCE (this pull request only):** add the "
            f"label **`gate-approved`** to pull request #{ctx['pr']}. The gate "
            "re-runs, lets that exact state through one time, removes the "
            "label, and records the approval in this issue. Any new push is "
            "checked again. Only security owners can use the label — anyone "
            "else adding it is reported.\n\n"
        )
    return (
        "### 🔑 For the security owner only — approving an exception\n\n"
        "**Option A — allow exactly this finding permanently:** if a finding "
        "above is a *deliberate* fake value (documentation, test data), add "
        "its fingerprint line(s) below to the file `.gitleaksignore` in the "
        "repository root, in a pull request. Because that pull request edits a "
        "protection file, the gate will flag it too — approve it once with the "
        "`gate-approved` label (see Option B) to merge it.\n\n"
        "```\n" + "\n".join(fps) + "\n```\n\n"
        + once +
        "The gate does not silently trust anyone: **every** protection-file "
        "change and **every** `gitleaks:allow` self-approval is flagged, and "
        "the only way through is a security owner adding the `gate-approved` "
        "label — an action GitHub attributes to you unforgeably. That is why "
        "approval always flows through an owner, even for an owner's own "
        "change.\n"
    )


def main():
    try:
        return _main()
    except Exception as e:  # noqa: BLE001
        print(f"::warning::Secret Gate: GitHub-issue alert failed ({e}). "
              f"The change is still blocked.")
        return 0


def _main():
    report_path = sys.argv[1] if len(sys.argv) > 1 else "gitleaks-report.json"
    source_repo = gh("GITHUB_REPOSITORY")
    api_url = gh("GITHUB_API_URL", "https://api.github.com")

    # v3: prefer the PRIVATE central security repo when configured — only the
    # people invited there see the alert or get notified.
    central_repo = gh("SECURITY_ALERTS_REPO")
    central_token = gh("SECURITY_ALERTS_TOKEN")
    if central_repo:
        # Central alerting was DELIBERATELY configured. If the token is
        # missing/empty we must NOT quietly fall back to a local issue — on a
        # public repo that would publish the incident the manager asked to
        # keep private. Refuse and warn; the change stays blocked regardless.
        if not central_token:
            print("::warning::Secret Gate: SECURITY_ALERTS_REPO is set but "
                  "SECURITY_ALERTS_TOKEN is missing/empty. Refusing to post a "
                  "possibly-public local issue — no alert opened. Add the "
                  "SECURITY_ALERTS_TOKEN secret. The change is still blocked.")
            return 0
        issues_repo, token, central = central_repo, central_token, True
    else:
        issues_repo, token, central = source_repo, gh("GITHUB_TOKEN"), False

    if not token or not source_repo:
        print("::warning::Secret Gate: no token/repository available "
              "(fork PR?) — cannot open an alert issue. Change still blocked.")
        return 0

    raw = Path(report_path).read_text() if Path(report_path).exists() else "[]"
    try:
        findings = json.loads(raw or "[]")
    except json.JSONDecodeError:
        findings = []
    if not isinstance(findings, list):
        findings = []
    findings = [f for f in findings if isinstance(f, dict)]
    if not findings:
        print("No findings — no issue opened.")
        return 0

    for f in findings:
        f["_sev"] = severity_of(f.get("RuleID", ""))
    findings.sort(key=lambda f: f.get("_sev") != "CRITICAL")
    n_crit = sum(1 for f in findings if f.get("_sev") == "CRITICAL")
    n_high = len(findings) - n_crit

    server = gh("GITHUB_SERVER_URL", "https://github.com")
    ctx = {
        "kind": gh("SCAN_KIND", "incoming"),
        "event": gh("EVENT_NAME"),
        "branch": gh("BRANCH_NAME"),
        "default_branch": gh("DEFAULT_BRANCH", "main"),
        "pr": gh("PR_NUMBER"),
        "actor": gh("GITHUB_ACTOR", "unknown"),
        "approved": gh("GATE_APPROVED").lower() == "true",
        "approver": gh("APPROVER", "unknown"),
        "hist_since": gh("HISTORY_SINCE"),
        "hist_until": gh("HISTORY_UNTIL"),
    }
    run_url = f"{server}/{source_repo}/actions/runs/{gh('GITHUB_RUN_ID', '0')}"
    if ctx["kind"] == "history":
        where = "history audit (manager-run)"
    elif ctx["pr"]:
        where = f"pull request #{ctx['pr']} by @{ctx['actor']}"
    elif ctx["event"] == "push":
        where = f"push to `{ctx['branch'] or '?'}` by @{ctx['actor']}"
    else:
        where = f"manual scan by @{ctx['actor']}"

    # Dedup marker derived from the FINDINGS (fingerprints), not the run's SHA:
    # a push and its pull request trigger two separate runs with different
    # GITHUB_SHAs but identical findings — one incident must mean one issue.
    # The SOURCE repo is part of the digest: in the central alert repo, the
    # same fake secret in two different repos must be two separate incidents.
    fps = sorted({str(f.get("Fingerprint") or
                      f"{f.get('Commit','')}:{f.get('File','')}:{f.get('RuleID','')}:{f.get('StartLine','')}")
                  for f in findings})
    digest = hashlib.sha256((source_repo + "\n" + "\n".join(fps)).encode()).hexdigest()[:16]
    marker = f"<!-- layer-security-gate:fp:{digest} -->"

    recipients = load_recipients()
    mentions = " ".join("@" + n for n in recipients)

    # Same findings already have an open issue? Then this is a REPEAT (or the
    # approval of a known incident): don't duplicate the issue — add a comment
    # instead, which GitHub also emails to everyone mentioned/subscribed.
    #
    # We match on the hidden MARKER in the body, NOT on a label: a triager who
    # removes the `secret-gate` label (or a close+reopen) must not cause a
    # duplicate incident. We also PAGINATE — in a busy central alert repo the
    # matching issue can be well past the first 100 open issues.
    #
    # More than one issue can carry the same marker: a push and its pull
    # request fire two runs at the same moment, and both can pass the "does an
    # issue exist yet?" check before either has created one. So collect EVERY
    # match and pick deterministically: prefer the thread that was opened FOR
    # this pull request (an approval's audit comment must land on the PR's own
    # thread, not the racing push-event twin), then the oldest issue —
    # whichever run lost the race keeps commenting where the story started.
    matches = []
    try:
        for page in range(1, 21):  # up to 2000 open issues; then give up and create
            batch = api("GET",
                        f"{api_url}/repos/{issues_repo}/issues"
                        f"?state=open&per_page=100&page={page}", token)
            if not isinstance(batch, list) or not batch:
                break
            for it in batch:
                if isinstance(it, dict) and "pull_request" not in it \
                        and marker in (it.get("body") or ""):
                    matches.append(it)
    except urllib.error.HTTPError:
        pass  # listing failed — fall through and try to create anyway

    existing_issue = None
    if matches:
        if ctx["pr"]:
            # The body's Trigger line reads "pull request #<n> by @<actor>" —
            # the trailing non-digit keeps #7 from matching #70.
            needle = f"pull request #{ctx['pr']} "
            pr_matches = [m for m in matches if needle in (m.get("body") or "")]
            if pr_matches:
                matches = pr_matches
        existing_issue = min(matches, key=lambda m: m.get("number") or 0)

    if existing_issue is not None:
        num = existing_issue.get("number")
        if ctx["approved"]:
            comment = (
                f"✅ **Exception approved by a security owner** — "
                f"@{ctx['approver']} added the `gate-approved` label, and "
                f"the gate let this exact pull-request state through "
                f"**once**.\n\n"
                f"- **Where:** {where} (`{source_repo}`)\n"
                f"- **Run:** {run_url}\n"
                f"- **Scope:** this one approval only — the label was "
                f"consumed, new pushes are checked again, and nothing "
                f"was added to `.gitleaksignore`.\n\n"
                f"{mentions}\n\n"
                f"*This comment is the audit record of the approval.*")
        elif ctx["kind"] == "history":
            # A history audit only NOTIFIES — it never blocks or changes
            # anything (Section 9 of SETUP_GUIDE.md). Repeats here just mean
            # the secret is still sitting in old commits, unrotated; saying
            # "blocked" or "attempted" would misrepresent what this run does.
            comment = (
                f"🔎 **Still there** — this history audit found the same "
                f"secret(s) in past commits again.\n\n"
                f"- **Where:** {where} (`{source_repo}`)\n"
                f"- **When:** this run → {run_url}\n"
                f"- **Not blocked** (a history scan never blocks anything) — "
                f"the fix is to **rotate** every un-rotated secret above, then "
                f"add its fingerprint to `.gitleaksignore` once rotated (see "
                f"the issue description) so future runs stop re-flagging it.\n\n"
                f"{mentions}\n\n"
                f"*Full details are in the issue description above.*")
        elif ctx["kind"] != "history" and ctx["event"] == "push" \
                and ctx["branch"] == ctx["default_branch"]:
            # A push run cannot block anything — and on the default branch the
            # change has LANDED. The most common benign cause is the merge of
            # a pull request an owner just approved (its audit comment sits in
            # this same thread); saying "still blocked" here would be false.
            comment = (
                f"ℹ️ **The same finding(s) have now landed on "
                f"`{ctx['default_branch']}`** — this run scanned a completed "
                f"push, so nothing was (or could be) blocked.\n\n"
                f"- **Where:** {where} (`{source_repo}`)\n"
                f"- **When:** this run → {run_url}\n"
                f"- **If a security owner's approval comment appears above**, "
                f"this is that pull request being merged — expected, no action "
                f"needed beyond the usual: a fake value stays a fake value, a "
                f"real one still needs rotation.\n"
                f"- **If there is NO approval above**, treat this as a live "
                f"incident: the change reached `{ctx['default_branch']}` "
                f"without an approval — rotate now and remove it.\n\n"
                f"{mentions}\n\n"
                f"*Full details are in the issue description above.*")
        else:
            comment = (
                f"⚠️ **It happened again** — the same blocked finding(s) "
                f"were attempted once more.\n\n"
                f"- **Where:** {where} (`{source_repo}`)\n"
                f"- **When:** this run → {run_url}\n"
                f"- **Still blocked:** yes\n\n"
                f"{mentions}\n\n"
                f"*Full details are in the issue description above. If the "
                f"secret has not been rotated yet, do it now — every retry "
                f"means the value is still live somewhere.*")
        try:
            api("POST", f"{api_url}/repos/{issues_repo}/issues/{num}/comments",
                token, {"body": comment})
            print(f"Known incident — commented on alert issue #{num} "
                  f"(recipients emailed again).")
            return 0
        except urllib.error.HTTPError as e:
            print(f"::warning::Secret Gate: could not comment on alert issue "
                  f"#{num} (HTTP {e.code}). The change is still blocked.")
            return 0

    access_note = ""
    if central and recipients:
        access_note = (
            "\n> ℹ️ Mentions only notify people who can see this private "
            "repository — make sure every recipient above has been invited "
            "to it.\n"
        )

    body = (
        f"{marker}\n"
        + ("## ✅ The secret gate recorded a manager-approved exception\n\n"
           if ctx["approved"] else
           "## 🚨 The secret gate fired — this needs your attention\n\n")
        + (f"**Notifying:** {mentions}\n" if mentions else
           "> ⚠️ No recipients configured. Add GitHub usernames to "
           "`.github/alert-recipients.txt` so people get notified.\n")
        + access_note + "\n"
        + f"- **Repository:** [`{source_repo}`]({server}/{source_repo})\n"
        f"- **Trigger:** {where}\n"
        f"- **Findings:** {n_crit} CRITICAL, {n_high} HIGH\n"
        f"- **CI run:** {run_url}\n\n"
        + situation_section(ctx, findings) + "\n\n"
        "## 🔎 Exactly what was found\n\n"
        + findings_table(findings, ctx, server, source_repo) + "\n\n"
        + ("" if ctx["approved"] else
           "## ✅ What to do now\n"
           "1. **Rotate every secret above at its provider** (create a new one, "
           "revoke the old). It touched a commit — treat it as exposed, even if "
           "the change was blocked.\n"
           "2. Have the developer move it to an environment variable / a "
           "git-ignored `.env` file, and re-do the change on a **fresh branch** "
           "whose history never contained the secret (pushing a \"remove it\" "
           "commit on the same branch is NOT enough — the gate will keep "
           "blocking, by design).\n"
           "3. Close this issue once rotation is done.\n\n"
           + manager_section(findings, ctx)) +
        "\n*Secret values are shown redacted on purpose. The developer was "
        "shown only a generic \"blocked\" message — details live only here. "
        "— Layer Security (automated).*"
    )

    short = source_repo.split("/", 1)[-1]
    prefix = f"[{short}] " if central else ""
    if ctx["approved"]:
        title = (f"{prefix}✅ Exception approved by @{ctx['approver']} — "
                 f"PR #{ctx['pr']} allowed once")
    elif ctx["kind"] == "history":
        title = (f"{prefix}🔎 History scan: {len(findings)} secret(s) in past "
                 f"commits — rotation needed")
    elif ctx["event"] == "push":
        # A push run only alerts — the push itself has already landed, so
        # "blocked" would be false. Only a pull request's MERGE gets blocked.
        if ctx["branch"] == ctx["default_branch"]:
            title = (f"{prefix}🚨 Secret reached {ctx['default_branch']} — "
                     f"{n_crit} critical / {n_high} high ({where})")
        else:
            title = (f"{prefix}🚨 Secret pushed — {n_crit} critical / "
                     f"{n_high} high ({where})")
    else:
        title = (f"{prefix}🚨 Secret blocked — {n_crit} critical / "
                 f"{n_high} high ({where})")
    # Issue titles render markdown literally; strip backticks for readability.
    title = title.replace("`", "")

    payload = {"title": title, "body": body, "labels": ["secret-gate"]}
    try:
        issue = api("POST", f"{api_url}/repos/{issues_repo}/issues", token, payload)
        num = issue.get("number")
        dest = f"privately in {issues_repo}" if central else f"in this repo"
        print(f"Opened alert issue #{num} {dest}; "
              f"notified: {mentions or '(no recipients configured)'}")
    except urllib.error.HTTPError as e:
        detail = e.read().decode()[:200] if hasattr(e, "read") else ""
        if central:
            # Privacy first: never fall back to a (possibly public) local
            # issue when the manager asked for private alerting.
            print(f"::warning::Secret Gate: could not reach the private alert "
                  f"repository (HTTP {e.code}). Check that the "
                  f"SECURITY_ALERTS_TOKEN secret is valid (not expired) and can "
                  f"open issues in {issues_repo}. The change is still blocked.")
        else:
            print(f"::warning::Secret Gate: could not open alert issue "
                  f"(HTTP {e.code}: {detail}). The change is still blocked. "
                  f"Ensure the workflow has 'issues: write' permission.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
