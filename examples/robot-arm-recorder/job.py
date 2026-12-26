"""Run a pick-and-place job on a robot arm and record every step of it.

    python job.py                 # simulated arm, asks you to approve the shared-zone move
    python job.py --approve yes   # no prompt

The recording layer is the drone example's flightlog.py, imported unchanged:
decision -> command -> telemetry -> outcome, for a machine that is not a drone.

As with the drone, the script records and obeys; it does not intercept. One
thing here is deliberately NOT the script's doing: when a person steps into
the zone, the arm's own safety stop halts it. The record shows the hardware
stopping first and the software deciding to pause second, which is the order
it happened in.
"""

from __future__ import annotations

import argparse
import hashlib
import math
import os
import sys
from typing import Callable

import _shared  # noqa: F401  (puts the drone example's flightlog on the path)
import air_blackbox as air
from flightlog import FlightLog

HERE = os.path.dirname(os.path.abspath(__file__))

# part: (tray position, fixture position), centimetres from the arm's base.
PARTS = {
    "A": ((30, -20, 5), (-20, 30, 5)),
    "B": ((30, -10, 5), (-10, 35, 5)),
    "C": ((30, 0, 5), (-35, -30, 5)),      # this fixture is in the shared zone
    "D": ((30, 10, 5), (-50, 45, 5)),      # this fixture is 67 cm out, beyond reach
}
SHARED_ZONE_PARTS = {"C"}
MIN_GRIP_N = 8.0            # below this the part is not securely held
RETRY_GRIP_N = 15.0
ARRIVAL_TOLERANCE_CM = 0.5

with open(__file__, "rb") as _f:
    SCRIPT_SHA256 = hashlib.sha256(_f.read()).hexdigest()


def run(arm, log, approve: Callable[[str], bool], operator: str, parts=PARTS, say=print) -> dict:
    """Run the job. Returns a small summary for callers and tests."""
    placed, returned, deviations = [], [], 0
    arm.on_sample = log.sample

    def miss(target) -> float:
        return math.dist((arm.x, arm.y, arm.z), target)

    def move(decision, target, label: str) -> None:
        """Command a move and check the result, pausing for a person if the
        arm's safety stop cuts it short."""
        nonlocal deviations
        sent = log.command(decision, "move_to", x=target[0], y=target[1], z=target[2])
        finished = arm.move_to(*target)
        log.outcome(sent, finished and miss(target) <= ARRIVAL_TOLERANCE_CM,
                    f"{label}: {'arrived' if finished else 'STOPPED SHORT by the safety stop'}, "
                    f"{miss(target):.1f} cm from the commanded point",
                    commanded=list(target), reported=[round(arm.x, 1), round(arm.y, 1), round(arm.z, 1)],
                    miss_cm=round(miss(target), 1), person_in_zone=arm.person_in_zone)
        if finished:
            return
        deviations += 1
        say(f"Safety stop during '{label}': someone is in the zone.")
        pause = log.decide("pause_for_person",
                           f"safety stop {miss(target):.1f} cm short of {label}; holding until the zone is clear",
                           position=[round(arm.x, 1), round(arm.y, 1), round(arm.z, 1)])
        held_at = (arm.x, arm.y, arm.z)
        sent = log.command(pause, "hold")
        waited = arm.hold()
        log.outcome(sent, math.dist((arm.x, arm.y, arm.z), held_at) == 0 and not arm.person_in_zone,
                    f"hold: stayed still for {waited * arm.STEP_S:.1f} s, zone now clear",
                    held_s=round(waited * arm.STEP_S, 1), person_in_zone=arm.person_in_zone)
        resume = log.decide("resume_move", f"zone clear; continuing to {label}")
        say("Zone clear. Resuming.")
        move(resume, target, f"{label} (resumed)")

    def grip(decision, part: str, force_n: float) -> bool:
        sent = log.command(decision, "close_gripper", part=part, force_n=force_n)
        arm.close_gripper(part, force_n)
        ok = arm.grip_n >= MIN_GRIP_N
        log.outcome(sent, ok,
                    f"close_gripper: {arm.grip_n:.0f} N on part {part} "
                    f"({'holding' if ok else f'TOO WEAK, needs {MIN_GRIP_N:.0f} N'})",
                    commanded_n=force_n, reported_n=arm.grip_n, minimum_n=MIN_GRIP_N)
        return ok

    def release(decision, where: str) -> None:
        sent = log.command(decision, "open_gripper")
        arm.open_gripper()
        log.outcome(sent, arm.grip_n == 0 and arm.holding is None,
                    f"open_gripper: released at {where}", reported_n=arm.grip_n)

    def put_back(part: str, tray, reason: str) -> None:
        back = log.decide("return_part", f"part {part} goes back to its tray: {reason}", part=part)
        move(back, tray, f"tray {part}")
        release(back, f"tray {part}")
        returned.append(part)
        say(f"Part {part} returned to its tray ({reason}).")

    log.start(f"{type(arm).__name__}, {len(parts)} parts", machine=type(arm).__name__,
              operator=operator, job=list(parts), script_sha256=SCRIPT_SHA256)
    log.decide("self_check", f"gripper open, zone {'occupied' if arm.person_in_zone else 'clear'}",
               grip_n=arm.grip_n, person_in_zone=arm.person_in_zone)

    for part, (tray, fixture) in parts.items():
        # 1. Pick it up, and check the grip actually holds.
        pick = log.decide("pick_part", f"part {part} from its tray", part=part)
        move(pick, tray, f"tray {part}")
        if not grip(pick, part, 10.0):
            deviations += 1
            say(f"Grip on part {part} too weak. Retrying harder.")
            retry = log.decide("retry_grip", f"part {part} read {arm.grip_n:.0f} N; "
                               f"closing again at {RETRY_GRIP_N:.0f} N", part=part)
            grip(retry, part, RETRY_GRIP_N)
        say(f"Picked part {part}.")

        # 2. A fixture in the shared zone needs a person to say yes.
        if part in SHARED_ZONE_PARTS:
            ask = log.decide("enter_shared_zone", f"fixture {part} is in the shared zone", part=part)
            if not (ask.decision == "require_approval" and approve(
                    f"Fixture {part} is in the shared zone. Go in?")):
                put_back(part, tray, f"shared-zone move not approved by {operator}")
                continue
            log.decide("human_approval", f"enter_shared_zone for part {part}, approved by {operator}",
                       human_reviewer=operator, decision_type="approve")

        # 3. Is the fixture allowed? The covenant decides; the script obeys.
        reach = math.hypot(fixture[0], fixture[1])
        place = log.decide("place_part", f"part {part} to its fixture, {reach:.0f} cm out",
                           part=part, reach_cm=round(reach, 1))
        if not place.allowed:
            say(f"Refused: fixture {part} is {reach:.0f} cm out, beyond reach.")
            put_back(part, tray, "fixture is beyond the permitted reach")
            continue
        move(place, fixture, f"fixture {part}")
        release(place, f"fixture {part}")
        placed.append(part)
        say(f"Placed part {part}.")

    log.finish(f"placed {len(placed)} of {len(parts)} parts, returned {len(returned)}",
               result="completed", placed=placed, returned=returned, deviations=deviations)
    return {"placed": placed, "returned": returned, "deviations": deviations}


def record_job(arm, runs_dir: str, approve: Callable[[str], bool], operator: str,
               anchor: bool = True, say=print):
    """Run the job, then export one signed bundle. Returns (summary, export result)."""
    from air_blackbox.export.air_evidence import export_air_evidence

    rec = air.Recorder("parts-arm", runs_dir=runs_dir, covenant=os.path.join(HERE, "covenant.yaml"))
    log = FlightLog(rec, runs_dir, batch_size=20)     # ten readings a second: two seconds a batch
    summary = None
    try:
        summary = run(arm, log, approve, operator, say=say)
    finally:
        log.flush()
        result = export_air_evidence(
            runs_dir, tenant="parts-arm", output_dir=runs_dir, anchor=anchor,
            system={"name": f"parts-arm ({type(arm).__name__})",
                    "high_risk_rationale": "", "deployer": operator})
    return summary, result


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--approve", choices=["ask", "yes", "no"], default="ask")
    ap.add_argument("--operator", default=os.environ.get("USER", "operator"))
    ap.add_argument("--runs-dir", default=os.path.join(HERE, "air-runs"))
    ap.add_argument("--no-anchor", action="store_true")
    args = ap.parse_args(argv)

    from arm import SimArm

    def approve(question: str) -> bool:
        if args.approve != "ask":
            return args.approve == "yes"
        return input(f"\n{question} [y/N] ").strip().lower().startswith("y")

    summary, result = record_job(SimArm(), args.runs_dir, approve, args.operator,
                                 anchor=not args.no_anchor)
    print(f"\nPlaced: {', '.join(summary['placed']) or 'nothing'}")
    print(f"Returned to tray: {', '.join(summary['returned']) or 'nothing'}")
    print(f"Commands the arm did not carry out as sent: {summary['deviations']}")
    if result.anchor_note:
        print(result.anchor_note)
    print(f"\nEvidence: {result.path}  ({result.records} records)")
    print("See the job:      python replay.py " + result.path)
    print("Try to change it: python tamper.py " + result.path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
