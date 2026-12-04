"""The drone flight-recorder example: the flight makes the decisions it claims
to, each command traces back to a decision and forward to an outcome, the
evidence verifies, and a rewritten decision or a rewritten movement is caught
- by the Python verifier and by the page at /verify.

    pip install pytest playwright && playwright install chromium
    python -m pytest tests/test_drone_demo.py
"""
import functools, glob, http.server, json, os, socketserver, sys, threading, zipfile

import pytest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
EXAMPLE = os.path.join(ROOT, "examples", "drone-flight-recorder")
sys.path.insert(0, EXAMPLE)

import flightlog  # noqa: E402
import mission  # noqa: E402
import replay  # noqa: E402
import tamper  # noqa: E402
from drone import SimDrone  # noqa: E402

PORT = 8936


def run_flight(runs_dir, approve=True, drone=None):
    """Fly the simulated mission and return (summary, bundle path, records)."""
    summary, result = mission.record_flight(drone or SimDrone(), str(runs_dir), lambda q: approve,
                                            "test-operator", anchor=False, say=lambda *_: None)
    with zipfile.ZipFile(result.path) as z:
        records = [json.loads(line) for line in z.read("records/actions.jsonl").decode().splitlines()]
    return summary, result.path, records


def decisions(records):
    """The decisions, without the command / telemetry / outcome bookkeeping."""
    return [r["action"] for r in records if r["action"] not in replay.BOOKKEEPING]


def test_flight_records_every_decision(tmp_path):
    summary, _, records = run_flight(tmp_path)
    assert summary == {"visited": ["gate", "tank", "fence-line"], "refused": ["far-corner"],
                       "aborted": True, "took_off": True, "deviations": 1}
    assert decisions(records) == [
        "preflight_check", "take_off", "fly_to_waypoint", "fly_to_waypoint",
        "descend_for_inspection", "human_approval", "fly_to_waypoint", "fly_to_waypoint",
        "correct_position", "switch_position_source", "abort_mission", "return_to_home", "land"]
    assert records[0]["action"] == "flight_start" and records[-1]["action"] == "flight_end"

    by_action = {r["action"]: r for r in records}
    # The out-of-geofence waypoint is on record as refused, not silently skipped.
    refused = [r for r in records if r["status"] == "blocked"]
    assert [r["context"]["waypoint"] for r in refused] == ["far-corner"]
    assert refused[0]["covenant_decision"] == "forbid"
    # The inspection needed a person, and the record names who said yes.
    assert by_action["descend_for_inspection"]["covenant_decision"] == "require_approval"
    assert by_action["human_approval"]["screening"]["human_reviewer"] == "test-operator"
    # Losing GPS and giving up early are both there, with the numbers.
    assert by_action["switch_position_source"]["context"]["to_source"] == "dead_reckoning"
    assert by_action["abort_mission"]["context"]["reason"] == "battery_reserve"
    # Start and finish say which script flew and how it ended.
    assert by_action["flight_start"]["context"]["script_sha256"] == mission.SCRIPT_SHA256
    assert by_action["flight_end"]["context"]["result"] == "aborted_early"
    # Every record carries the hash of the rules it was decided under.
    assert len({r["covenant_hash"] for r in records}) == 1


def test_every_command_traces_to_a_decision_and_has_an_outcome(tmp_path):
    _, bundle, records = run_flight(tmp_path)
    by_hash = {r["chain_hash"]: r for r in records}
    commands = [r for r in records if r["action"] == "command_sent"]
    outcomes = {r["context"]["of_command"]: r for r in records if r["action"] == "outcome_check"}
    assert len(commands) == 9
    for c in commands:
        decided_by = by_hash[c["context"]["decided_by"]]
        assert decided_by["covenant_decision"] == "permit"       # nothing refused was ever sent
        assert decided_by["chain_seq"] < c["chain_seq"] < outcomes[c["chain_hash"]]["chain_seq"]
    # A refused decision leads to no command at all.
    refused = next(r for r in records if r["status"] == "blocked")
    assert refused["chain_hash"] not in {c["context"]["decided_by"] for c in commands}

    # The gust: one command not carried out, noticed, decided on again, then fine.
    results = [o["context"]["result"] for o in sorted(outcomes.values(), key=lambda r: r["chain_seq"])]
    assert results.count("deviation") == 1
    missed = next(o for o in outcomes.values() if o["context"]["result"] == "deviation")
    assert missed["context"]["miss_m"] == pytest.approx(1.63, abs=0.01)
    retry = next(r for r in records if r["action"] == "correct_position")
    assert retry["chain_seq"] > missed["chain_seq"]

    # Telemetry: every reading in the bundle is covered by a fingerprint in the chain.
    assert flightlog.check_telemetry(bundle) == []
    batches = [r for r in records if r["action"] == "telemetry_batch"]
    covered = sum(b["context"]["last_line"] - b["context"]["first_line"] + 1 for b in batches)
    assert covered == by_hash[records[-1]["chain_hash"]]["context"]["telemetry_readings"] == 68
    assert all(b["context"]["during_command"] in by_hash for b in batches)


def test_declined_inspection_is_recorded_and_not_flown(tmp_path):
    _, bundle, records = run_flight(tmp_path, approve=False)
    assert "human_approval" not in decisions(records)
    skipped = next(r for r in records if r["action"] == "skip_inspection")
    assert skipped["screening"]["human_reviewer"] == "test-operator"
    sent = [r["context"]["command"] for r in records if r["action"] == "command_sent"]
    assert "descend" not in sent
    # No descent to hide, so the movement tamper shifts a position instead; still caught.
    assert tamper.main([bundle]) == 0


def test_low_battery_never_takes_off(tmp_path):
    summary, _, records = run_flight(tmp_path, drone=SimDrone(battery_pct=30))
    assert summary["took_off"] is False
    assert [r["action"] for r in records] == ["flight_start", "preflight_check",
                                              "abort_mission", "flight_end"]


def test_second_flight_in_the_same_directory_keeps_its_telemetry_straight(tmp_path):
    run_flight(tmp_path)
    _, bundle, records = run_flight(tmp_path)
    assert len({r["context"]["flight_id"] for r in records if r["action"] == "flight_start"}) == 2
    assert flightlog.check_telemetry(bundle) == []
    assert replay.main([bundle]) == 0


def test_rewritten_decision_is_caught(tmp_path):
    _, bundle, _ = run_flight(tmp_path)
    assert tamper.check(bundle)[0] is True
    doctored = str(tmp_path / "doctored.air-evidence")
    before, after = tamper.rewrite(bundle, doctored)
    assert before.startswith("abort_mission") and "mission completed" in after
    passed, why = tamper.check(doctored)
    assert passed is False and "records/actions.jsonl" in why


def test_rewritten_movement_is_caught_and_located(tmp_path):
    _, bundle, records = run_flight(tmp_path)
    doctored = str(tmp_path / "doctored.air-evidence")
    before, after = tamper.rewrite_telemetry(bundle, doctored)
    assert "altitude 3.0 m" in before and "altitude 10.0 m" in after
    # The decisions are byte-for-byte untouched...
    with zipfile.ZipFile(bundle) as a, zipfile.ZipFile(doctored) as b:
        assert a.read("records/actions.jsonl") == b.read("records/actions.jsonl")
    # ...and the file is still refused, with the changed stretch named.
    passed, why = tamper.check(doctored)
    assert passed is False and "attachments/telemetry.jsonl" in why
    located = flightlog.check_telemetry(doctored)
    assert len(located) == 2 and all("readings were changed" in p for p in located)
    assert replay.main([doctored]) == 1          # a failed file is not replayed
    assert tamper.main([bundle]) == 0


def test_replay_tells_the_flight_back(tmp_path, capsys):
    _, bundle, _ = run_flight(tmp_path)
    assert replay.main([bundle]) == 0
    out = capsys.readouterr().out
    assert "fly_to_waypoint  [REFUSED]  'far-corner'" in out
    assert "FAIL    fence-line: MISSED, 1.6 m" in out
    assert "moved 12.0 m to (0.0, 12.0)" in out            # first leg counted from the ground
    assert "position source gps -> dead_reckoning" in out  # visible in telemetry before the script reacts
    assert "ENDED: aborted early" in out


# --- the same files, through the page a non-engineer would use ----------

class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def _launch(p):
    """As in test_verify_edges.py: CHROMIUM_PATH, then PLAYWRIGHT_BROWSERS_PATH, then the default."""
    exe = os.environ.get("CHROMIUM_PATH")
    if not exe:
        base = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
        if base:
            hits = sorted(glob.glob(os.path.join(base, "chromium-*", "chrome-linux", "chrome")))
            exe = hits[-1] if hits else None
    return p.chromium.launch(executable_path=exe) if exe else p.chromium.launch()


def test_verify_page_accepts_the_flight_and_refuses_both_rewrites(tmp_path):
    sync_api = pytest.importorskip("playwright.sync_api")
    _, bundle, _ = run_flight(tmp_path)
    bad_decision = str(tmp_path / "decision.air-evidence")
    bad_movement = str(tmp_path / "movement.air-evidence")
    tamper.rewrite(bundle, bad_decision)
    tamper.rewrite_telemetry(bundle, bad_movement)

    socketserver.TCPServer.allow_reuse_address = True
    server = socketserver.TCPServer(("127.0.0.1", PORT), functools.partial(_Quiet, directory=ROOT))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with sync_api.sync_playwright() as p:
            browser = _launch(p)

            def verdict(path):
                page = browser.new_page()
                page.goto(f"http://127.0.0.1:{PORT}/verify.html")
                page.set_input_files("#file", path)
                page.wait_for_selector(".verdict h2", timeout=20000)
                page.wait_for_function(
                    "() => !document.querySelector('.verdict h2').innerText.includes('Checking')",
                    timeout=20000)
                return page.inner_text(".verdict h2").strip(), page.inner_text("#out")

            good_heading, good_body = verdict(bundle)
            rewrites = [verdict(bad_decision), verdict(bad_movement)]
            browser.close()
    finally:
        server.shutdown()

    # A human approval that names its reviewer is not a screening decision.
    # The page used to count it as one and reject this genuine file.
    assert "does not match the records" not in good_body, good_body
    assert "Do not rely" not in good_heading, good_heading
    for heading, body in rewrites:
        assert "Do not rely" in heading, heading
        assert "Tampered" in body
