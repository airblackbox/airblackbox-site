"""The sample evidence pack: keys are really checked, no secret or applicant
detail is recorded, and the pack says what the evidence does not show.

    pip install pytest air-blackbox tombstone-ai
    python -m pytest tests/test_hiring_evidence_pack.py
"""
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import zipfile

import pytest

pytest.importorskip("tombstone")
from air_blackbox.evidence_verify import verify_bundle  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EXAMPLE = os.path.join(ROOT, "examples", "hiring-evidence-pack")

# Run in a separate process, because the older example also has a run.py.
DRIVER = """
import json, sys
sys.path.insert(0, sys.argv[1])
import run
print("RESULT" + json.dumps(run.main(sys.argv[2:])))
"""


def make(out, *flags):
    done = subprocess.run([sys.executable, "-B", "-c", DRIVER, EXAMPLE, "--out", str(out), *flags],
                          capture_output=True, text=True, timeout=60, env={**os.environ, "AIR_BLACKBOX_TELEMETRY": "off"})
    assert done.returncode == 0, done.stderr
    result = json.loads(done.stdout.split("RESULT")[1])
    with open(result["pack"], encoding="utf-8") as f:
        return result, re.sub(r"<[^>]+>", " ", f.read())


def inside(bundle):
    with zipfile.ZipFile(bundle) as z:
        return b"".join(z.read(n) for n in z.namelist()).decode()


@pytest.fixture(scope="module")
def full(tmp_path_factory):
    return make(tmp_path_factory.mktemp("p") / "run")


def test_the_pack_finds_the_key_problems(full):
    result, pack = full
    assert result["complete"] and result["intact"] and result["log_ok"]
    asks = " ".join(result["attention"])
    assert "Nobody owns the key 'manage-applications'" in asks
    assert "'sourcing-trial' was shut off on 2026-12-01, and something tried to use it 2 times" in asks
    assert "A-107 was rejected" in asks and len(result["attention"]) == 4
    assert "No. 2 of 3 working keys have one." in pack and "overruled the AI on 1 of 8" in pack


def test_the_pack_and_the_file_count_the_same_missing_reasons(full):
    """/verify shows the count in the file's own summary, so the two must agree."""
    result, pack = full
    with zipfile.ZipFile(result["bundle"]) as z:
        summary = z.read("manifest.json").decode()
    counts = [int(n) for n in re.findall(r'"[a-z_]*without_reason[a-z_]*":\s*(\d+)', summary)]
    assert counts == [1], summary
    assert "2 of 3 give a reason" in pack


def test_no_key_or_applicant_detail_is_recorded(full):
    result, pack = full
    out = os.path.dirname(result["pack"])
    with open(os.path.join(out, "tombstone-log.jsonl")) as f:
        everything = inside(result["bundle"]) + pack + f.read()
    assert len(result["secrets"]) == 4
    for secret in result["secrets"]:
        assert secret not in everything and hashlib.sha256(secret.encode()).hexdigest() not in everything
    for private in ("Casey Lindqvist", "casey@applicant.example", "000-12-0103"):
        assert private not in everything


def test_a_missing_rejection_is_reported_though_the_file_verifies(tmp_path):
    result, pack = make(tmp_path / "run", "--leave-one-out")
    assert verify_bundle(result["bundle"], out=io.StringIO())["alterations"] == 0
    assert not result["complete"] and "Missing: A-105" in pack and "Incomplete" in pack
    assert "2 of 2 recorded rejections" in pack


KEY_CHECKS = """
import os, sys, tempfile
sys.path.insert(0, sys.argv[1])
import air_blackbox as air
from keyring import Key, KeyGate, Keyring
from desk import Desk
d = tempfile.mkdtemp()
desk = Desk(d + "/db")
rec = air.record("t", runs_dir=d + "/r", covenant=sys.argv[1] + "/covenant.yaml", anchor=False)
ring = Keyring(rec)
gate = KeyGate(desk, rec, d + "/log", ring)
one = ring.approve(Key("one", "bot-a", ("read_application",), "O", "A", "2026-01-01"))
def ask(tool="read_application", agent="bot-a", secret=one, **args):
    return gate.call(tool, "try", agent=agent, secret=secret, **(args or {"ref": "A-101"})).get("error", "ok")
print(ask())
print(ask(agent="bot-b"))
for bad in ("one", "", None, one + "x", one.upper()):
    print(ask(secret=bad))
print(ask("send_message", to="hiring-team", body="hi"))
ring.shut_off("one", "A", "2026-01-02")
print(ask())
print(len(desk.account()["applications_read"]), len(desk.account()["messages_sent"]))
"""


def test_only_the_right_working_key_opens_a_tool():
    done = subprocess.run([sys.executable, "-B", "-c", KEY_CHECKS, EXAMPLE], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    lines = done.stdout.splitlines()
    assert lines[0] == "ok" and "belongs to bot-a" in lines[1]
    assert all("no key we know" in x for x in lines[2:7])
    assert "does not open 'send_message'" in lines[7] and "was shut off" in lines[8]
    assert lines[9] == "1 0"


def test_the_published_sample_matches_its_evidence():
    demo = os.path.join(ROOT, "demo", "hiring-evidence-pack")
    with open(demo + ".air-evidence", "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    with open(demo + ".html", encoding="utf-8") as f:
        page = f.read()
    assert digest in page and "Every person and company here is made up" in page
    assert verify_bundle(demo + ".air-evidence", out=io.StringIO())["fingerprint"] in page
    with open(demo + ".pdf", "rb") as f:
        assert len(re.findall(rb"/Type\s*/Page\b", f.read())) == 4
