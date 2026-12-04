"""The drone flight-recorder example: the flight makes the decisions it claims
to, the evidence verifies, and a rewritten record is caught - by the Python
verifier and by the page at /verify.

    pip install pytest playwright && playwright install chromium
    python -m pytest tests/test_drone_demo.py
"""
import functools, glob, http.server, json, os, socketserver, sys, threading, zipfile

import pytest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
EXAMPLE = os.path.join(ROOT, "examples", "drone-flight-recorder")
sys.path.insert(0, EXAMPLE)

import air_blackbox as air  # noqa: E402
import mission  # noqa: E402
import tamper  # noqa: E402
from drone import SimDrone  # noqa: E402

PORT = 8936


def run_flight(runs_dir, approve=True, drone=None):
    """Fly the simulated mission and return (summary, bundle path, records)."""
    with air.record("survey-drone", runs_dir=str(runs_dir),
                    covenant=os.path.join(EXAMPLE, "covenant.yaml"), anchor=False) as rec:
        summary = mission.fly(drone or SimDrone(), rec, lambda q: approve, "test-operator",
                              say=lambda *_: None)
    with zipfile.ZipFile(rec.bundle_path) as z:
        records = [json.loads(line) for line in z.read("records/actions.jsonl").decode().splitlines()]
    return summary, rec.bundle_path, records


def actions(records):
    return [r["action"] for r in records]


def test_flight_records_every_decision(tmp_path):
    summary, _, records = run_flight(tmp_path)
    assert summary == {"visited": ["gate", "tank", "fence-line"], "refused": ["far-corner"],
                       "aborted": True, "took_off": True}
    assert actions(records) == [
        "preflight_check", "take_off", "fly_to_waypoint", "fly_to_waypoint",
        "descend_for_inspection", "human_approval", "fly_to_waypoint", "fly_to_waypoint",
        "switch_position_source", "abort_mission", "return_to_home", "land"]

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
    # Every record carries the hash of the rules it was decided under.
    assert len({r["covenant_hash"] for r in records}) == 1


def test_declined_inspection_is_recorded_and_not_flown(tmp_path):
    drone = SimDrone()
    _, _, records = run_flight(tmp_path, approve=False, drone=drone)
    assert "human_approval" not in actions(records)
    skipped = next(r for r in records if r["action"] == "skip_inspection")
    assert skipped["screening"]["human_reviewer"] == "test-operator"


def test_low_battery_never_takes_off(tmp_path):
    summary, _, records = run_flight(tmp_path, drone=SimDrone(battery_pct=30))
    assert summary["took_off"] is False
    assert actions(records) == ["preflight_check", "abort_mission"]


def test_rewritten_record_is_caught(tmp_path):
    _, bundle, _ = run_flight(tmp_path)
    assert tamper.check(bundle)[0] is True
    doctored = str(tmp_path / "doctored.air-evidence")
    before, after = tamper.rewrite(bundle, doctored)
    assert before.startswith("abort_mission") and "mission completed" in after
    passed, why = tamper.check(doctored)
    assert passed is False and "records/actions.jsonl" in why
    assert tamper.main([bundle]) == 0


# --- the same two files, through the page a non-engineer would use ----------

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


def test_verify_page_accepts_the_flight_and_refuses_the_rewrite(tmp_path):
    sync_api = pytest.importorskip("playwright.sync_api")
    _, bundle, _ = run_flight(tmp_path)
    doctored = str(tmp_path / "doctored.air-evidence")
    tamper.rewrite(bundle, doctored)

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
            bad_heading, bad_body = verdict(doctored)
            browser.close()
    finally:
        server.shutdown()

    # A human approval that names its reviewer is not a screening decision.
    # The page used to count it as one and reject this genuine file.
    assert "does not match the records" not in good_body, good_body
    assert "Do not rely" not in good_heading, good_heading
    assert "Do not rely" in bad_heading, bad_heading
    assert "Tampered" in bad_body
