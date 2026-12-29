"""Turn a signed evidence file into a four-page pack for a customer's lawyers.

Every figure comes from the evidence file, compared with the hiring system's
own account. Questions the evidence cannot answer say so.
"""

from __future__ import annotations

import hashlib
import html
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "hiring-agent-report"))
from report import CSS, build, read_bundle  # noqa: E402

KEEP_YEARS = 4
WORDS = {"read_application": "Read applications", "send_message": "Send messages",
         "delete_application": "Delete applications"}
NOT_PROVEN = [
    "That the decisions were fair. Bias was not measured. That takes results by group and an independent audit.",
    "What an agent did without going through the gate. Only actions that pass through it are recorded.",
    "That a record was true when it was written. Owners and approval dates are what the company entered.",
    "Who made this file. Compare the signer's fingerprint with one the company gave you another way.",
]


def read_keys(records: list) -> list:
    """What the evidence says about each key: who allowed it, and what it was used for."""
    ctx = lambda r: r.get("context") or {}  # noqa: E731
    keys = {}
    for r in records:
        c = ctx(r)
        if r["action"] == "key_approved":
            keys[c["key"]] = {**c, "used": 0, "stopped": 0, "shut_off_on": "", "shut_off_by": ""}
        elif r["action"] == "key_shut_off":
            keys[c["key"]].update(shut_off_on=c["shut_off_on"], shut_off_by=c["by"])
        elif c.get("key") in keys:
            keys[c["key"]]["stopped" if r["action"] == "blocked_tool_call" else "used"] += 1
    return list(keys.values())


def gather(bundle: str, account: dict, ledger_path: str) -> dict:
    records, manifest, fingerprint, problem = read_bundle(bundle)
    s = build(records, manifest, problem, account, ledger_path)
    ctx, s["keys"], s["fingerprint"] = s["ctx"], read_keys(records), fingerprint
    s["suggested"] = {ctx(r)["ref"]: ctx(r)["suggested"] for r in records if r["action"] == "suggest_outcome"}
    s["criteria"] = next((ctx(r) for r in records if r["action"] == "criteria_set"), {})
    s["day"] = max(r["timestamp"] for r in records)[:10]
    s["overruled"] = [ctx(r)["ref"] for r in s["people"]
                      if s["suggested"].get(ctx(r)["ref"]) != {"advance_candidate": "advance"}.get(r["action"], "reject")]
    asks = []
    for k in s["keys"]:
        if not k["owner"] and not k["shut_off_on"]:
            asks.append(f"Nobody owns the key '{k['key']}', which can {', '.join(WORDS.get(o, o) for o in k['opens']).lower()}. "
                        "Name an owner or shut it off.")
        if not k["used"] and not k["shut_off_on"]:
            asks.append(f"The key '{k['key']}' did no approved work. Ask whether the agent needs it.")
        if k["shut_off_on"] and k["stopped"]:
            asks.append(f"The key '{k['key']}' was shut off on {k['shut_off_on']}, and something tried to use it "
                        f"{k['stopped']} times since. Find out where it is still stored.")
    s["attention"] = asks + s["attention"]
    return s


def questions(s: dict) -> list:
    """(question, answer, where to look). The last ones are not in the evidence, and say so."""
    live = [k for k in s["keys"] if not k["shut_off_on"]]
    owned = [k for k in live if k["owner"]]
    off = [k for k in s["keys"] if k["shut_off_on"]]
    rejected = [r for r in s["people"] if r["action"] == "reject_candidate"]
    named = [r for r in rejected if s["who"](r)]
    reasons = [r for r in rejected if s["ctx"](r).get("reason")]
    alone = [r for r in s["blocked"] if s["ctx"](r)["tool"] == "decide"]
    return [
        ("Which AI agents can reach applicant data?",
         f"{', '.join(sorted({k['agent'] for k in live}))}, using {len(live)} working keys.", "Page 1"),
        ("Does every key have an owner?",
         "Yes." if len(owned) == len(live) else f"No. {len(owned)} of {len(live)} working keys have one.", "Page 1"),
        ("Can you cut off an agent?",
         f"Yes. '{off[0]['key']}' was shut off on {off[0]['shut_off_on']}, and every try since was refused." if off
         else "Not shown. No key was shut off in this period.", "Page 1"),
        ("Can the AI reject someone by itself?",
         f"It tried {len(alone)} time{'s' * (len(alone) != 1)} and was stopped." if alone
         else "It did not try in this period.", "Page 2"),
        ("Who made each rejection, and why?",
         f"{len(named)} of {len(rejected)} recorded rejections name a person. {len(reasons)} of {len(rejected)} give a reason.", "Page 2"),
        ("Do people really review, or just click yes?",
         f"The person overruled the AI on {len(s['overruled'])} of {len(s['people'])} recorded decisions.", "Page 2"),
        ("Is anything missing from the record?",
         "Nothing, compared with the hiring system." if s["complete"] else "Yes. See what needs attention.", "Below"),
        ("Could someone have edited the record?",
         ("Not after it was signed. " if s["intact"] else "The file failed its check. ")
         + ("An outside service confirms when it existed." if s["anchored"]
            else "There is no outside timestamp, so it could have been rewritten before."), "Below"),
        ("Is our data used to train AI models?", "Not in the evidence. The company must answer this in writing.", ""),
        ("Has the tool been tested for bias?", "Not in the evidence. Ask for an independent audit.", ""),
    ]


EXTRA = """
.lede{font-size:15px;margin-top:10px}.small{font-size:12.5px;color:#4a5a70;margin-top:8px}.tag{white-space:nowrap}
.over{background:#eaf2fb}h1 span{display:block;font-size:15px;letter-spacing:0;color:#4a5a70;font-weight:400;margin-bottom:6px}
.lede+.wide{margin-top:8px}.foot{font-size:11.5px;color:#4a5a70;margin-top:26px;border-top:1px solid #ccd6e2;padding-top:6px}td b{font-weight:700}
@media print{h2{break-after:avoid;margin-top:14px}td,th{padding-top:3px;padding-bottom:3px}.foot{margin-top:10px}.answer{margin-top:10px;padding:8px 14px}h1{font-size:26px}}
@media(max-width:640px){.wide{overflow-x:auto}.wide table{min-width:560px}}
"""


def render(s: dict, digest: str) -> str:
    e, ctx, who = html.escape, s["ctx"], s["who"]
    bad = ' class="bad"'
    outcome = lambda x: {"advance": "Advance", "reject": "Reject"}.get(x, x)  # noqa: E731

    def table(head, rows):
        top = "<thead><tr>" + "".join(f"<th{' style=width:' + w if w else ''}>{e(h)}</th>" for h, w in head) + "</tr></thead>" if head else ""
        return f'<div class="wide" tabindex="0"><table>{top}<tbody>{"".join(rows)}</tbody></table></div>'

    keys = [f"<tr><td><b>{e(k['key'])}</b><br>{e(k['agent'])}</td><td{'' if k['owner'] else bad}>{e(k['owner']) or 'Nobody'}</td>"
            f"<td>{e(', '.join(WORDS.get(o, o) for o in k['opens']))}</td><td>{e(k['approved_by'])}<br>{e(k['approved_on'])}</td>"
            f"<td class=tag>{k['used']} done<br>{k['stopped']} stopped</td>"
            f"<td class=tag>{'Shut off<br>' + e(k['shut_off_on']) if k['shut_off_on'] else 'Working'}</td></tr>" for k in s["keys"]]
    stopped = [f"<tr><td>{e(r['detail'])}</td><td>{e(ctx(r)['why'])}</td><td>{e(ctx(r)['key'])}</td></tr>" for r in s["blocked"]]
    people = []
    for r in s["people"]:
        c, did = ctx(r), "advance" if r["action"] == "advance_candidate" else "reject"
        over = c["ref"] in s["overruled"]
        people.append(f"<tr{' class=over' if over else ''}><td class=ref>{e(c['ref'])}</td><td>{e(outcome(s['suggested'].get(c['ref'], '')))}</td>"
                      f"<td class=tag>{e(outcome(did))}{' (overruled AI)' if over else ''}</td><td class=tag>{e(who(r)) or 'Nobody named'}</td>"
                      f"<td{'' if c.get('reason') else bad}>{e(c.get('reason') or 'None recorded')}</td></tr>")
    asked = [f"<tr><td><b>{e(q)}</b></td><td{'' if where else ' class=bad style=font-weight:400'}>{e(a)}</td><td class=tag>{e(where) or 'Not here'}</td></tr>"
             for q, a, where in questions(s)]
    compared = []
    for r in s["rows"]:
        off = r["missing"] or r["extra"]
        says = ("Missing: " + ", ".join(r["missing"]) if r["missing"] else "Not in system: " + ", ".join(r["extra"])) if off else "Match"
        compared.append(f"<tr{bad if off else ''}><td>{e(r['label'])}</td><td class=num>{r['system']}</td><td class=num>{r['evidence']}</td><td>{e(says)}</td></tr>")
    until = f"{int(s['day'][:4]) + KEEP_YEARS}{s['day'][4:]}"
    keep = [("What the role asked for", "Yes", "Page 2"), ("What the AI suggested for each person", "Yes", "Page 2"),
            ("What was decided, by whom and why", "Yes" if s["complete"] else "Incomplete", "Page 2"),
            ("The applications themselves", "Left out", "Kept in the hiring system, because they hold personal details"),
            ("Bias tests and audit findings", "No", "None were supplied")]
    kept = [f"<tr><td>{e(a)}</td><td{'' if b in ('Yes', 'Left out') else bad}>{e(b)}</td><td>{e(c)}</td></tr>" for a, b, c in keep]
    trust = [("Unchanged since it was signed", "Yes" if s["intact"] else "NO"),
             (f"Tombstone's separate log shows the same {s['stops']} stops", "Yes" if s["log_ok"] else "NO"),
             ("An outside service timestamped it", "Yes" if s["anchored"] else "No. The company could have rewritten its own history before signing")]
    trust = [f"<tr><td style=width:52%>{e(a)}</td><td{bad if b == 'NO' else ''}>{e(b)}</td></tr>" for a, b in trust]
    ask = "<ol>" + "".join(f"<li>{e(a)}</li>" for a in s["attention"]) + "</ol>" if s["attention"] else '<p class="none">Nothing here needs a follow-up.</p>'
    crit = "; ".join(s["criteria"].get("criteria", [])) or "None recorded"
    foot = lambda n: f'<p class="foot">Sample evidence pack. Made-up people and company. Page {n} of 4</p>'  # noqa: E731
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sample Evidence Pack for AI Hiring Tools | AIR Blackbox</title><meta name="description" content="What a company selling an AI hiring tool can hand its customer's lawyers: who holds the keys, what the AI did, and who decided. All people are made up.">
<link rel="icon" href="/favicon.svg" type="image/svg+xml"><style>{CSS}{EXTRA}</style></head><body>
<section class="page"><p class="demo">Sample. Every person and company here is made up.</p>
<h1><span>Evidence pack: AI hiring assistant, shift lead role, {e(s['day'])}</span>Who holds the keys?</h1>
<p class="lede">An AI agent needs a key for everything it can reach. This page shows who answers for each one.</p>
{table([("Key and agent", "20%"), ("Owner", "17%"), ("What it opens", "16%"), ("Approved by", "20%"), ("What it did", ""), ("Now", "")], keys)}
<p class="small">Only key names are recorded, never the keys themselves.</p>
<h2>Needs your attention</h2><div class="ask">{ask}</div>
{foot(1)}</section>
<section class="page"><h1>What did the AI do, and who decided?</h1>
<p class="answer">The agents were stopped {len(s['blocked'])} times before something happened that shouldn't. A person overruled the AI's suggestion {len(s['overruled'])} time{'s' * (len(s['overruled']) != 1)}.</p>
<h2>What was stopped</h2>
{table([("What it tried", "44%"), ("Why it was stopped", "36%"), ("Key used", "")], stopped)}
<h2>Every decision</h2>
<p class="small" style="margin:0 0 6px">The role asked for: {e(crit)}. Set by {e(s['criteria'].get('set_by', 'nobody named'))}.</p>
{table([("Applicant", ""), ("AI suggested", ""), ("Person decided", ""), ("Who", ""), ("Reason", "")], people)}
{foot(2)}</section>
<section class="page"><h1>The questions customers ask</h1>
<p class="lede">Answers come from the evidence file. Where the evidence can't answer, it says so.</p>
{table([("Question", "34%"), ("Answer", ""), ("Look at", "11%")], asked)}
<h2>Is anything missing?</h2>
{table([("", "40%"), ("Hiring system", ""), ("Evidence file", ""), ("", "")], compared).replace('<th>Hiring system', '<th class="num">Hiring system').replace('<th>Evidence file', '<th class="num">Evidence file')}
<h2>Can the evidence be trusted?</h2>{table(None, trust)}
{foot(3)}</section>
<section class="page"><h1>Records to keep, and how to check them</h1>
<h2>California: keep for at least {KEEP_YEARS} years</h2>
<p class="small" style="margin:0 0 6px">Since October 1, 2025, California rules ask employers to keep records of automated hiring decisions for four years from the record or the decision, whichever is later. For this pack that means at least until {until}. This is a summary, not legal advice.</p>
{table([("Record", "38%"), ("In this pack", "19%"), ("Where", "")], kept)}
<h2>What this pack does not prove</h2><ul class="plain">{''.join(f'<li>{e(x)}</li>' for x in NOT_PROVEN)}</ul>
<h2>Check it yourself</h2>
<p style="font-size:13.5px">Open airblackbox.ai/verify and drop in the evidence file. It is checked in your browser and not uploaded.</p>
<p style="margin-top:6px"><code>Evidence file SHA-256: {e(digest)}<br>Signer fingerprint: {e(s['fingerprint'] or 'not available, the file failed its check')}</code></p>
{foot(4)}</section></body></html>
"""


def write_pack(bundle: str, account_path: str, ledger_path, out: str) -> dict:
    with open(account_path) as f:
        account = json.load(f)
    s = gather(bundle, account, str(ledger_path))
    with open(bundle, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    with open(out, "w", encoding="utf-8") as f:
        f.write(render(s, digest))
    return {k: s[k] for k in ("attention", "complete", "intact", "log_ok", "anchored")}
