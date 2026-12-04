"""The robot-arm example: the same recording layer as the drone, unchanged,
on a machine with different commands and different telemetry.

    python -m pytest tests/test_arm_demo.py
"""
import importlib.util, json, os, sys, zipfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
ARM = os.path.join(ROOT, "examples", "robot-arm-recorder")
DRONE = os.path.join(ROOT, "examples", "drone-flight-recorder")


def _load(name, folder, filename):
    """Both examples have a replay.py and a tamper.py, so load by path."""
    spec = importlib.util.spec_from_file_location(name, os.path.join(folder, filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sys.path.insert(0, DRONE)   # flightlog, and the drone replay/tamper the arm's wrap
sys.path.insert(0, ARM)     # _shared, arm
import flightlog  # noqa: E402

arm_sim = _load("arm_sim", ARM, "arm.py")
job = _load("arm_job", ARM, "job.py")
arm_replay = _load("arm_replay", ARM, "replay.py")
arm_tamper = _load("arm_tamper", ARM, "tamper.py")
flight_replay, flight_tamper = arm_replay.flight_replay, arm_tamper.flight_tamper


def run_job(runs_dir, approve=True, arm=None):
    summary, result = job.record_job(arm or arm_sim.SimArm(), str(runs_dir), lambda q: approve,
                                     "test-operator", anchor=False, say=lambda *_: None)
    with zipfile.ZipFile(result.path) as z:
        records = [json.loads(line) for line in z.read("records/actions.jsonl").decode().splitlines()]
    return summary, result.path, records


def decisions(records):
    return [r["action"] for r in records if r["action"] not in flight_replay.BOOKKEEPING]


def test_the_recording_layer_is_the_drones(tmp_path):
    # The claim this example exists to test: no arm-specific recording code.
    assert os.path.realpath(flightlog.__file__) == \
        os.path.realpath(os.path.join(DRONE, "flightlog.py"))
    assert job.FlightLog is flightlog.FlightLog
    assert not os.path.exists(os.path.join(ARM, "flightlog.py"))


def test_job_records_every_decision(tmp_path):
    summary, bundle, records = run_job(tmp_path)
    assert summary == {"placed": ["A", "B", "C"], "returned": ["D"], "deviations": 2}
    assert decisions(records) == [
        "self_check",
        "pick_part", "place_part",                                         # A
        "pick_part", "retry_grip", "place_part",                           # B: first grip too weak
        "pick_part", "enter_shared_zone", "human_approval", "place_part",  # C: needs a person
        "pick_part", "pause_for_person", "resume_move",                    # D: someone walks in
        "place_part", "return_part"]                                       # D: fixture refused
    by_action = {r["action"]: r for r in records}
    assert by_action["enter_shared_zone"]["covenant_decision"] == "require_approval"
    assert by_action["human_approval"]["screening"]["human_reviewer"] == "test-operator"
    refused = [r for r in records if r["status"] == "blocked"]
    assert [(r["action"], r["context"]["part"]) for r in refused] == [("place_part", "D")]
    assert flightlog.check_telemetry(bundle) == []


def test_hardware_stop_is_on_record_before_the_software_decides(tmp_path):
    _, bundle, records = run_job(tmp_path)
    by_hash = {r["chain_hash"]: r for r in records}
    outcomes = sorted((r for r in records if r["action"] == "outcome_check"),
                      key=lambda r: r["chain_seq"])
    failed = [o for o in outcomes if o["context"]["result"] == "deviation"]
    assert [by_hash[o["context"]["of_command"]]["context"]["command"] for o in failed] == \
        ["close_gripper", "move_to"]
    stopped = failed[1]
    assert stopped["context"]["person_in_zone"] is True and stopped["context"]["miss_cm"] > 30
    pause = next(r for r in records if r["action"] == "pause_for_person")
    assert stopped["chain_seq"] < pause["chain_seq"]      # stop first, decision second
    # While holding, the arm's reported position does not change and the curtain sees someone.
    hold = next(r for r in records if r["action"] == "command_sent"
                and r["context"]["command"] == "hold")
    with zipfile.ZipFile(bundle) as z:
        readings = [json.loads(line) for line in z.read(flightlog.TELEMETRY_MEMBER).decode().splitlines()]
    held = [x for b in records if b["action"] == "telemetry_batch"
            and b["context"]["during_command"] == hold["chain_hash"]
            for x in readings[b["context"]["first_line"]:b["context"]["last_line"] + 1]]
    assert len({(x["x"], x["y"], x["z"]) for x in held}) == 1
    assert sum(x["person_in_zone"] for x in held) == len(held) - 1


def test_declined_shared_zone_returns_the_part(tmp_path):
    summary, _, records = run_job(tmp_path, approve=False)
    assert summary["placed"] == ["A", "B"] and summary["returned"] == ["C", "D"]
    assert "human_approval" not in decisions(records)


def test_both_cover_ups_are_caught(tmp_path):
    _, bundle, _ = run_job(tmp_path)
    assert flight_tamper.check(bundle)[0] is True

    doctored = str(tmp_path / "decision.air-evidence")
    before, after = flight_tamper.rewrite(bundle, doctored, arm_tamper.COVER_UP)
    assert before.startswith("pause_for_person") and after.startswith("resume_move")
    assert flight_tamper.check(doctored)[0] is False

    doctored = str(tmp_path / "movement.air-evidence")
    before, after = flight_tamper.rewrite_telemetry(bundle, doctored, arm_tamper.nobody_was_there)
    assert before.startswith("person in zone from") and after == "person in zone: never"
    with zipfile.ZipFile(bundle) as a, zipfile.ZipFile(doctored) as b:
        assert a.read("records/actions.jsonl") == b.read("records/actions.jsonl")
    passed, why = flight_tamper.check(doctored)
    assert passed is False and "attachments/telemetry.jsonl" in why
    assert flightlog.check_telemetry(doctored)
    assert flight_tamper.main([bundle], cover_up=arm_tamper.COVER_UP,
                              edit=arm_tamper.nobody_was_there) == 0


def test_replay_prints_in_the_order_things_happened(tmp_path, capsys):
    _, bundle, _ = run_job(tmp_path)
    assert flight_replay.main([bundle], describe=arm_replay.movement, noun="JOB") == 0
    out = capsys.readouterr().out
    assert out.startswith("JOB ")
    assert "FAIL    close_gripper: 2 N on part B (TOO WEAK, needs 8 N)" in out
    assert "PERSON IN ZONE" in out
    # The grip on D was decided in step 11 but happened after the pause and the resume.
    stop, pause, resume, back, grip = (out.index(s) for s in (
        "STOPPED SHORT by the safety stop", "12. pause_for_person", "13. resume_move",
        "(back to step 11, pick_part)", "close_gripper: 10 N on part D"))
    assert stop < pause < resume < back < grip
