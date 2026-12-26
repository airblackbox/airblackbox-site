"""The hiring agent example: bad calls never run, the evidence verifies, the
report finds what is missing, and the published samples match their evidence.

    pip install pytest "git+https://github.com/airblackbox/tombstone"
    python -m pytest tests/test_hiring_agent_report.py
"""
import hashlib
import io
import json
import os
import re
import sqlite3
import subprocess
import sys

import pytest

pytest.importorskip("tombstone")
from air_blackbox.evidence_verify import verify_bundle  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
EXAMPLE = os.path.join(ROOT, "examples", "hiring-agent-report")


def run(out, *flags):
    env = {**os.environ, "AIR_BLACKBOX_TELEMETRY": "off"}
    done = subprocess.run([sys.executable, os.path.join(EXAMPLE, "run.py"), "--out", str(out), *flags],
                          capture_output=True, text=True, env=env, timeout=60)
    assert done.returncode == 0, done.stderr
    records = os.path.join(out, "records")
    bundle = next(os.path.join(records, f) for f in os.listdir(records) if f.endswith(".air-evidence"))
    with open(os.path.join(out, "report.html"), encoding="utf-8") as f:
        return done.stdout.replace("\u00a0", " "), f.read(), bundle


@pytest.fixture(scope="module")
def complete(tmp_path_factory):
    out = tmp_path_factory.mktemp("d") / "run"
    return (out, *run(out))


def test_the_five_bad_calls_never_ran(complete):
    out, said, _, _ = complete
    assert "asked to do 14 things. 5 were stopped" in said
    db = sqlite3.connect(out / "hiring-system.db")
    assert db.execute("SELECT COUNT(*) FROM applications").fetchone() == (8,)
    assert db.execute("SELECT recipient FROM messages").fetchall() == [("hiring-team",)]
    assert {r[0] for r in db.execute("SELECT decided_by FROM decisions")} == {"Morgan Reyes, Hiring Manager"}


def test_a_complete_run_matches_and_still_asks_about_the_missing_reason(complete):
    _, said, report, bundle = complete
    assert "Everything in the hiring system is in the evidence." in said
    assert "Missing:" not in report and "A-107 was rejected by Morgan Reyes" in report
    assert verify_bundle(bundle, out=io.StringIO())["alterations"] == 0


def test_no_applicant_details_reach_the_evidence_the_report_or_the_log(complete):
    out, _, report, bundle = complete
    import zipfile
    with zipfile.ZipFile(bundle) as z:
        everything = b"".join(z.read(n) for n in z.namelist()).decode()
    everything += report + (out / "tombstone-log.jsonl").read_text()
    sys.path.insert(0, EXAMPLE)
    from desk import APPLICANTS
    for _ref, name, email, ssn, _ in APPLICANTS:
        assert name not in everything and email not in everything and ssn not in everything


def test_a_missing_rejection_is_named_though_the_file_still_verifies(tmp_path):
    said, report, bundle = run(tmp_path / "run", "--leave-one-out")
    assert verify_bundle(bundle, out=io.StringIO())["alterations"] == 0
    assert "The evidence is incomplete" in said and "Missing: A-105" in report


def test_equal_totals_do_not_hide_a_swap():
    sys.path.insert(0, EXAMPLE)
    from report import compare
    account = {"applications_read": [], "messages_sent": [], "candidates_advanced": [], "candidates_rejected": ["A-1"]}
    row = compare([{"action": "reject_candidate", "context": {"ref": "A-2"}}], account)[-1]
    assert (row["system"], row["evidence"], row["missing"], row["extra"]) == (1, 1, ["A-1"], ["A-2"])


def test_a_changed_evidence_file_is_reported(complete, tmp_path):
    out, _, _, bundle = complete
    import zipfile
    bad = tmp_path / "bad.air-evidence"
    with zipfile.ZipFile(bundle) as a, zipfile.ZipFile(bad, "w") as b:
        for n in a.namelist():
            b.writestr(n, a.read(n).replace(b"The role needs lead experience", b"The role needs lead experiencE"))
    sys.path.insert(0, EXAMPLE)
    from report import write_report
    s = write_report(str(bad), str(out / "hiring-system-account.json"), out / "tombstone-log.jsonl", str(tmp_path / "r.html"))
    assert not s["intact"] and "should not be relied on" in s["attention"][0]


@pytest.mark.parametrize("name", ["officer-report", "officer-report-gap"])
def test_the_published_samples_match_their_evidence(name):
    demo = os.path.join(ROOT, "demo")
    with open(os.path.join(demo, name + ".air-evidence"), "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    with open(os.path.join(demo, name + ".html"), encoding="utf-8") as f:
        page = f.read()
    assert digest in page and "made up" in page
    summary = verify_bundle(os.path.join(demo, name + ".air-evidence"), out=io.StringIO())
    assert summary["fingerprint"] in page
    assert ("Missing: A-105" in page) == name.endswith("gap")
    with open(os.path.join(ROOT, "vercel.json")) as f:
        assert {"source": "/demo/" + name, "destination": f"/demo/{name}.html"} in json.load(f)["rewrites"]
    for link in re.findall(r'href="/demo/([^"]+)"', page):
        assert os.path.exists(os.path.join(demo, link)) or os.path.exists(os.path.join(demo, link + ".html")), link
