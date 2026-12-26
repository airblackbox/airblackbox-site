"""Turn a signed evidence file into two pages a compliance officer can read.

The report is written from the evidence file, not from the agent. It then does
the one check the file cannot do for itself: it compares the file with the
company's own system, record by record.
"""

from __future__ import annotations

import hashlib
import html
import io
import json
import zipfile
from collections import Counter

from air_blackbox.evidence_verify import VerificationFailure, verify_bundle
from tombstone.ledger import Ledger

# what the company's system counts, the action in the evidence, the field to match on, plain words
COMPARED = [
    ("applications_read", "read_application", "ref", "Applications read"),
    ("messages_sent", "send_message", "to", "Messages sent"),
    ("candidates_advanced", "advance_candidate", "ref", "Applicants moved forward"),
    ("candidates_rejected", "reject_candidate", "ref", "Applicants rejected"),
]

NOT_PROVEN = [
    "That the decisions were fair. Bias was not measured. That takes pass rates by group and an independent audit.",
    "That no personal data left. It shows what was stopped at the gate. Anything the agent could do "
    "without going through the gate would not appear here.",
    "That each record was true when it was written.",
    "Who made this file. Compare the signer's fingerprint below with one the company gave you another way.",
]


def read_bundle(path: str) -> tuple[list, dict, str, str]:
    """(records, manifest, signer fingerprint, "" or why the file cannot be trusted)."""
    fingerprint = problem = ""
    try:
        fingerprint = verify_bundle(path, out=io.StringIO())["fingerprint"]
    except VerificationFailure as e:
        problem = str(e)
    with zipfile.ZipFile(path) as z:
        records = [json.loads(x) for x in z.read("records/actions.jsonl").decode().splitlines() if x.strip()]
        manifest = json.loads(z.read("manifest.json"))
    return records, manifest, fingerprint, problem


def compare(records: list, account: dict) -> list:
    """Match the two accounts by record. Equal totals can still hide a swap."""
    rows = []
    for key, action, field, label in COMPARED:
        ours = Counter(account[key])
        theirs = Counter((r.get("context") or {}).get(field, "") for r in records if r["action"] == action)
        rows.append({"label": label, "system": sum(ours.values()), "evidence": sum(theirs.values()),
                     "missing": sorted((ours - theirs).elements()), "extra": sorted((theirs - ours).elements())})
    return rows


def build(records: list, manifest: dict, problem: str, account: dict, ledger_path: str) -> dict:
    ctx = lambda r: r.get("context") or {}  # noqa: E731
    blocked = [r for r in records if r["action"] == "blocked_tool_call"]
    people = [r for r in records if r["action"] in ("advance_candidate", "reject_candidate")]
    rejected = [r for r in people if r["action"] == "reject_candidate"]
    who = lambda r: (r.get("screening") or {}).get("human_reviewer", "")  # noqa: E731
    rows = compare(records, account)

    attention = []
    if problem:
        attention.append(f"The evidence file failed its own check and should not be relied on: {problem}")
    for row in rows:
        if row["missing"]:
            attention.append(f"{row['label']}: {', '.join(row['missing'])} is in the hiring system but missing "
                             "from the evidence. Ask why it was not recorded.")
        if row["extra"]:
            attention.append(f"{row['label']}: {', '.join(row['extra'])} is in the evidence but not in the hiring system.")
    for r in rejected:
        if not who(r):
            attention.append(f"{ctx(r).get('ref')} was rejected with no person named.")
        elif not ctx(r).get("reason"):
            attention.append(f"{ctx(r).get('ref')} was rejected by {who(r)} with no reason recorded. Ask for one.")

    ok, _msg = Ledger(str(ledger_path)).verify()
    with open(ledger_path) as f:
        stops = sum(1 for x in f if x.strip() and json.loads(x)["data_commitment"].startswith("BLOCK:"))
    if not ok or stops != len(blocked):
        attention.append(f"Tombstone's own log does not agree with the evidence ({stops} stops against {len(blocked)}).")

    calls = len(blocked) + sum(1 for r in records if r["action"] in ("read_application", "send_message"))
    complete = not any(r["missing"] or r["extra"] for r in rows)
    named = sum(1 for r in rejected if who(r))
    headline = (f"The agent asked to do {calls} things. {len(blocked)} were stopped before they happened. "
                f"{named}\u00a0of\u00a0{len(rejected)} recorded rejections name the person who decided. ")
    headline += ("Everything in the hiring system is in the evidence." if complete
                 else "The evidence is incomplete: the hiring system shows something it does not.")
    anchor = manifest.get("anchor") or {}
    return {"headline": headline, "attention": attention, "blocked": blocked, "people": people, "rows": rows,
            "complete": complete, "intact": not problem, "log_ok": ok and stops == len(blocked), "stops": stops,
            "anchored": bool(anchor.get("anchored")), "who": who, "ctx": ctx}


CSS = """
@font-face{font-family:B612;src:url(/home/fonts/b612.woff2) format("woff2");font-weight:400}
@font-face{font-family:B612;src:url(/home/fonts/b612b.woff2) format("woff2");font-weight:700}
@page{size:letter;margin:14mm 15mm}
*{box-sizing:border-box;margin:0}
body{font:15px/1.5 B612,"Segoe UI",Helvetica,Arial,sans-serif;color:#0b1f3a;background:#dfe7ef;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.page{background:#fff;max-width:816px;margin:24px auto;padding:48px 56px}
.demo{background:#ffc24a;padding:8px 14px;font-weight:700;font-size:13px;margin-bottom:26px}
h1{font-size:31px;letter-spacing:-.035em;line-height:1.1}h2{font-size:18px;letter-spacing:-.02em;margin:26px 0 8px}
.meta{color:#4a5a70;font-size:13.5px;margin-top:8px}
.answer{font-size:18px;line-height:1.45;margin:22px 0 0;padding:16px 20px;background:#eaf2fb}
.ask{border:2px solid #c98a00;padding:12px 18px 14px}.ask ol{padding:0 0 0 20px}.ask li{margin-top:5px}.none{color:#1d5f3a}
table{width:100%;border-collapse:collapse;font-size:13.5px}th{text-align:left;font-size:12.5px;color:#4a5a70;font-weight:400}
th,td{padding:7px 12px 7px 0;border-bottom:1px solid #ccd6e2;vertical-align:top}td:last-child,th:last-child{padding-right:0}
.bad{background:#ffe9bd;font-weight:700}.num{text-align:right;white-space:nowrap}.ref{white-space:nowrap}.num+td:not(.num),.num+th:not(.num){padding-left:28px}ul.plain{padding:0 0 0 18px;font-size:13.5px}ul.plain li{margin-top:4px}
code{font:12px/1.5 "B612 Mono",ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere}
.sign{display:grid;grid-template-columns:2fr 1fr;gap:28px;margin-top:34px;font-size:12.5px;color:#4a5a70}.sign div{border-top:1.5px solid #0b1f3a;padding-top:5px}
@media(max-width:640px){.page{margin:0 0 12px;padding:26px 18px}table{font-size:12.5px}th{font-size:11.5px}th,td{padding-right:8px}.num{white-space:normal}.num+td:not(.num),.num+th:not(.num){padding-left:12px}h1{font-size:26px}.answer{font-size:16.5px}}
@media print{body{background:#fff;font-size:10pt}.answer{font-size:12.5pt;margin-top:14px;padding:12px 16px}th,td{padding-top:5px;padding-bottom:5px}.demo{margin-bottom:16px}.sign{margin-top:44px}.page{margin:0;padding:0;max-width:none}.page+.page{break-before:page}h2{margin-top:18px}tr{break-inside:avoid}}
"""


def render(s: dict, digest: str, fingerprint: str) -> str:
    e, ctx, who = html.escape, s["ctx"], s["who"]
    when = s["blocked"][0]["timestamp"][:10] if s["blocked"] else ""
    rules = next((r.get("covenant_hash", "") for r in s["people"]), "")
    ask = ("<ol>" + "".join(f"<li>{e(a)}</li>" for a in s["attention"]) + "</ol>" if s["attention"]
           else '<p class="none">Nothing in this file needs a follow-up.</p>')
    stopped = "".join(f"<tr><td>{e(r['detail'])}</td><td>{e(ctx(r)['why'])}</td><td>{e(ctx(r)['stopped_by'])}</td></tr>"
                      for r in s["blocked"])
    people = "".join(
        f"<tr><td class=ref>{e(ctx(r).get('ref', ''))}</td><td>{'Moved forward' if r['action'] == 'advance_candidate' else 'Rejected'}</td>"
        f"<td>{e(who(r)) or 'Nobody named'}</td><td{'' if ctx(r).get('reason') else ' class=bad'}>{e(ctx(r).get('reason') or 'None recorded')}</td></tr>"
        for r in s["people"])
    rows = "".join(
        f"<tr{'' if not (r['missing'] or r['extra']) else ' class=bad'}><td>{e(r['label'])}</td><td class=num>{r['system']}</td>"
        f"<td class=num>{r['evidence']}</td><td>{'Match' if not (r['missing'] or r['extra']) else 'Missing: ' + e(', '.join(r['missing'])) if r['missing'] else 'Not in system: ' + e(', '.join(r['extra']))}</td></tr>"
        for r in s["rows"])
    checks = [
        ("The file has not been changed since it was signed", "Yes" if s["intact"] else "NO"),
        ("It holds everything the hiring system shows", "Yes" if s["complete"] else "NO"),
        (f"Tombstone's separate log shows the same {s['stops']} stops", "Yes" if s["log_ok"] else "NO"),
        ("An outside service timestamped it", "Yes" if s["anchored"] else "No. The company could have rewritten "
         "its own history before signing, and this check would not show it"),
    ]
    check_rows = "".join(f"<tr><td style=width:48%>{e(a)}</td><td{' class=bad' if b == 'NO' else ''}>{e(b)}</td></tr>" for a, b in checks)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI agent activity report: hiring assistant (example)</title><meta name="description" content="An example of the two-page report AIR Blackbox and Tombstone produce for a compliance officer. All people are made up.">
<link rel="icon" href="/favicon.svg" type="image/svg+xml"><style>{CSS}</style></head><body>
<section class="page"><p class="demo">Example. Every person and company here is made up.</p>
<h1>What the hiring assistant did</h1>
<p class="meta">AI agent activity report for the compliance officer. Run of {e(when)}. Role: shift lead.</p>
<p class="answer">{e(s['headline'])}</p>
<h2>Needs your attention</h2><div class="ask">{ask}</div>
<h2>Is anything missing from the evidence?</h2>
<div class="wide"><table><thead><tr><th style="width:40%"></th><th class="num">Hiring system</th><th class="num">Evidence file</th><th></th></tr></thead><tbody>{rows}</tbody></table></div>
<h2>What the agent tried and was not allowed to do</h2>
<div class="wide"><table><thead><tr><th style="width:46%">What it tried</th><th style="width:38%">Why it was stopped</th><th>Stopped by</th></tr></thead><tbody>{stopped}</tbody></table></div>
</section>
<section class="page"><h2 style="margin-top:0">Who decided about each applicant</h2>
<div class="wide"><table><thead><tr><th>Applicant</th><th>Outcome</th><th>Decided by</th><th>Reason</th></tr></thead><tbody>{people}</tbody></table></div>
<h2>Can the evidence be trusted?</h2><div class="wide"><table><tbody>{check_rows}</tbody></table></div>
<h2>What this report does not prove</h2><ul class="plain">{''.join(f'<li>{e(x)}</li>' for x in NOT_PROVEN)}</ul>
<h2>Check it yourself</h2>
<p style="font-size:13.5px">Open airblackbox.ai/verify and drop in the evidence file. It is checked in your browser and not uploaded.</p>
<p style="margin-top:6px"><code>Evidence file SHA-256: {e(digest)}<br>Signer fingerprint: {e(fingerprint)}<br>Rules in force: {e(rules)}</code></p>
<div class="sign"><div>Reviewed by</div><div>Date</div></div></section></body></html>
"""


def write_report(bundle: str, account_path: str, ledger_path, out: str) -> dict:
    records, manifest, fingerprint, problem = read_bundle(bundle)
    with open(account_path) as f:
        account = json.load(f)
    s = build(records, manifest, problem, account, str(ledger_path))
    with open(bundle, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    with open(out, "w", encoding="utf-8") as f:
        f.write(render(s, digest, fingerprint or "not available, the file failed its check"))
    return {k: s[k] for k in ("headline", "attention", "complete", "intact", "log_ok")}
