"""Fly a waypoint mission and record every decision the script makes.

    python mission.py                 # simulated drone, asks you to approve the inspection
    python mission.py --approve yes   # no prompt
    python mission.py --tello         # a real Tello (needs: pip install djitellopy)

When it finishes it prints the path of a signed .air-evidence file. Drop that
file on https://airblackbox.ai/verify, or run replay.py or tamper.py on it.

Each step is recorded as a chain: the decision, the command it led to, the
telemetry the drone reported while carrying it out, and a check of whether it
ended up where it was told. See flightlog.py.

The script records; it does not intercept. Each rec.action(...) call returns
the covenant's verdict and the script is what honours it. That is the honest
shape of this demo: the record proves what the script decided and under
which rules, not that the aircraft could not have done otherwise.
"""

from __future__ import annotations

import argparse
import hashlib
import math
import os
import sys
from typing import Callable

import air_blackbox as air

from flightlog import FlightLog

HERE = os.path.dirname(os.path.abspath(__file__))

# (name, x, y) in metres from home. "far-corner" is outside the 30 m geofence
# on purpose, and "tank" is the one the operator is asked about.
MISSION = [
    ("gate", 0, 12),
    ("tank", 14, 12),
    ("far-corner", 30, 25),
    ("fence-line", 14, -8),
    ("shed", -15, -8),
]
INSPECT_AT = "tank"
RESERVE_PCT = 15.0          # never plan to land with less than this
MIN_TAKEOFF_PCT = 50.0
ARRIVAL_TOLERANCE_M = 0.5   # further than this from the commanded point is a deviation

# Which version of this script flew. Recorded at flight_start, so a later
# argument about "what the software was" has something to point at.
with open(__file__, "rb") as _f:
    SCRIPT_SHA256 = hashlib.sha256(_f.read()).hexdigest()


def fly(drone, log, approve: Callable[[str], bool], operator: str,
        mission=MISSION, say=print) -> dict:
    """Run the mission. Returns a small summary for callers and tests.

    Every step has the same shape: record the decision, record the command it
    led to, let the aircraft move (its telemetry is fingerprinted into the
    chain as it arrives), then record whether it ended up where it was told.
    """
    visited, refused, deviations, aborted = [], [], 0, False
    known_source = drone.position_source
    drone.on_sample = log.sample

    def drain_for(metres: float) -> float:
        return metres * getattr(drone, "drain_pct_per_m", 0.5)

    def go_to(decision, x: float, y: float, label: str) -> bool:
        """Command a move and check the result. True if the drone got there."""
        sent = log.command(decision, "fly_to", x=x, y=y)
        drone.fly_to(x, y)
        miss = math.hypot(drone.x - x, drone.y - y)
        ok = miss <= ARRIVAL_TOLERANCE_M
        log.outcome(sent, ok,
                    f"{label}: {'arrived' if ok else 'MISSED'}, {miss:.1f} m from the commanded "
                    f"point (tolerance {ARRIVAL_TOLERANCE_M} m)",
                    commanded=[x, y], reported=[round(drone.x, 2), round(drone.y, 2)],
                    miss_m=round(miss, 2), tolerance_m=ARRIVAL_TOLERANCE_M)
        return ok

    def change_altitude(decision, command: str, metres: float, target_m: float) -> None:
        sent = log.command(decision, command, metres=metres)
        getattr(drone, command)(metres)
        off = abs(drone.altitude_m - target_m)
        log.outcome(sent, off <= ARRIVAL_TOLERANCE_M,
                    f"{command}: altitude {drone.altitude_m:.1f} m, commanded {target_m:.1f} m",
                    commanded_alt_m=target_m, reported_alt_m=round(drone.altitude_m, 2))

    log.start(f"{type(drone).__name__}, battery {drone.battery_pct:.0f}%, {len(mission)} waypoints",
              aircraft=type(drone).__name__, operator=operator,
              mission=[name for name, _, _ in mission], script_sha256=SCRIPT_SHA256)

    log.decide("preflight_check",
               f"battery {drone.battery_pct:.0f}%, position source {known_source}",
               battery_pct=round(drone.battery_pct, 1), position_source=known_source)
    if drone.battery_pct < MIN_TAKEOFF_PCT:
        log.decide("abort_mission",
                   f"battery {drone.battery_pct:.0f}% is below the {MIN_TAKEOFF_PCT:.0f}% needed to take off",
                   battery_pct=round(drone.battery_pct, 1), reason="battery_below_takeoff_minimum")
        log.finish("never took off", result="aborted_before_takeoff")
        say("Not taking off: battery too low.")
        return {"visited": visited, "refused": refused, "aborted": True, "took_off": False,
                "deviations": 0}

    takeoff = log.decide("take_off", "climbing to 10 m")
    sent = log.command(takeoff, "take_off", altitude_m=10.0)
    drone.take_off(10.0)
    log.outcome(sent, abs(drone.altitude_m - 10.0) <= ARRIVAL_TOLERANCE_M,
                f"take_off: altitude {drone.altitude_m:.1f} m, commanded 10.0 m",
                commanded_alt_m=10.0, reported_alt_m=round(drone.altitude_m, 2))
    say("Airborne.")

    for name, x, y in mission:
        # 1. Has the position source changed since we last looked?
        source = drone.position_source
        if source != known_source:
            log.decide("switch_position_source",
                       f"{known_source} lost at {drone.position}; continuing on {source}",
                       from_source=known_source, to_source=source,
                       position=list(drone.position))
            say(f"Position source changed: {known_source} -> {source}.")
            known_source = source

        # 2. Can we afford this leg and still get home with the reserve?
        leg = math.hypot(x - drone.x, y - drone.y)
        home_after = math.hypot(x, y)
        needed = drain_for(leg + home_after) + RESERVE_PCT
        if drone.battery_pct < needed:
            log.decide("abort_mission",
                       f"battery {drone.battery_pct:.0f}% cannot cover '{name}' and the trip home "
                       f"with a {RESERVE_PCT:.0f}% reserve (needs {needed:.0f}%)",
                       battery_pct=round(drone.battery_pct, 1), needed_pct=round(needed, 1),
                       skipped_waypoint=name, reason="battery_reserve")
            say(f"Aborting before '{name}': battery {drone.battery_pct:.0f}%, needs {needed:.0f}%.")
            aborted = True
            break

        # 3. Is the waypoint allowed? The covenant decides; the script obeys.
        verdict = log.decide("fly_to_waypoint", f"'{name}' at ({x}, {y})",
                             waypoint=name, distance_from_home_m=round(home_after, 1),
                             position_source=known_source)
        if not verdict.allowed:
            refused.append(name)
            say(f"Refused '{name}': {home_after:.0f} m from home is outside the geofence.")
            continue
        if not go_to(verdict, x, y, name):
            # 4. Told to go somewhere, ended up somewhere else. Decide again.
            deviations += 1
            miss = math.hypot(drone.x - x, drone.y - y)
            say(f"Missed '{name}' by {miss:.1f} m. Correcting.")
            retry = log.decide("correct_position",
                               f"'{name}' missed by {miss:.1f} m; commanding it again",
                               waypoint=name, miss_m=round(miss, 2))
            go_to(retry, x, y, f"{name} (second attempt)")
        visited.append(name)
        say(f"Reached '{name}'. Battery {drone.battery_pct:.0f}%.")

        # 5. The one step a person has to approve.
        if name == INSPECT_AT:
            ask = log.decide("descend_for_inspection", f"descend to 3 m over '{name}'",
                             waypoint=name, target_altitude_m=3)
            if ask.decision == "require_approval" and approve(
                    f"Descend to 3 m over '{name}' for a close look?"):
                approved = log.decide("human_approval",
                                      f"descend_for_inspection over '{name}', approved by {operator}",
                                      human_reviewer=operator, decision_type="approve")
                change_altitude(approved, "descend", 7.0, 3.0)
                change_altitude(approved, "climb", 7.0, 10.0)
                say(f"Inspected '{name}', approved by {operator}.")
            else:
                log.decide("skip_inspection",
                           f"descend_for_inspection over '{name}' was not approved by {operator}",
                           human_reviewer=operator, decision_type="decline")
                say(f"Skipped the inspection of '{name}'.")

    home = log.decide("return_to_home", f"from {drone.position}, battery {drone.battery_pct:.0f}%",
                      battery_pct=round(drone.battery_pct, 1), mission_completed=not aborted)
    go_to(home, 0, 0, "home")
    landing = log.decide("land", f"over home with battery {drone.battery_pct:.0f}%",
                         battery_pct=round(drone.battery_pct, 1))
    sent = log.command(landing, "land")
    drone.land()
    log.outcome(sent, drone.altitude_m <= ARRIVAL_TOLERANCE_M,
                f"land: altitude {drone.altitude_m:.1f} m",
                commanded_alt_m=0.0, reported_alt_m=round(drone.altitude_m, 2))
    log.finish(f"{'aborted early' if aborted else 'completed'}: visited {len(visited)} of "
               f"{len(mission)} waypoints, landed with battery {drone.battery_pct:.0f}%",
               result="aborted_early" if aborted else "completed",
               visited=visited, refused=refused, deviations=deviations,
               battery_pct=round(drone.battery_pct, 1))
    say(f"Landed. Battery {drone.battery_pct:.0f}%.")
    return {"visited": visited, "refused": refused, "aborted": aborted, "took_off": True,
            "deviations": deviations}


def record_flight(drone, runs_dir: str, approve: Callable[[str], bool], operator: str,
                  anchor: bool = True, say=print):
    """Fly, then export one signed bundle holding the records and the telemetry.

    Returns (summary, export result). The export happens even if the flight
    raised: the record of a flight that went wrong is the one people ask for.
    """
    from air_blackbox.export.air_evidence import export_air_evidence

    rec = air.Recorder("survey-drone", runs_dir=runs_dir,
                       covenant=os.path.join(HERE, "covenant.yaml"))
    log = FlightLog(rec, runs_dir)
    summary = None
    try:
        summary = fly(drone, log, approve, operator, say=say)
    finally:
        log.flush()
        # Not Recorder.export(): that leaves attachments out, and the
        # telemetry readings are an attachment.
        result = export_air_evidence(
            runs_dir, tenant="survey-drone", output_dir=runs_dir, anchor=anchor,
            system={"name": f"survey-drone ({type(drone).__name__})",
                    "high_risk_rationale": "", "deployer": operator})
    return summary, result


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--tello", action="store_true", help="fly a real Tello instead of the simulator")
    ap.add_argument("--approve", choices=["ask", "yes", "no"], default="ask",
                    help="how to answer the inspection approval (default: ask)")
    ap.add_argument("--operator", default=os.environ.get("USER", "operator"),
                    help="name recorded as the approving person")
    ap.add_argument("--runs-dir", default=os.path.join(HERE, "air-runs"),
                    help="where the records, signing key and bundle are written")
    ap.add_argument("--no-anchor", action="store_true",
                    help="skip the external timestamp (the verifier will say so)")
    args = ap.parse_args(argv)

    if args.tello:
        from drone import TelloDrone
        drone = TelloDrone()
    else:
        from drone import SimDrone
        drone = SimDrone()

    def approve(question: str) -> bool:
        if args.approve != "ask":
            return args.approve == "yes"
        return input(f"\n{question} [y/N] ").strip().lower().startswith("y")

    summary, result = record_flight(drone, args.runs_dir, approve, args.operator,
                                    anchor=not args.no_anchor)

    print(f"\nVisited: {', '.join(summary['visited']) or 'nothing'}")
    if summary["refused"]:
        print(f"Refused by the covenant: {', '.join(summary['refused'])}")
    if summary["deviations"]:
        print(f"Commands the drone did not carry out as sent: {summary['deviations']}")
    if result.anchor_note:
        print(result.anchor_note)
    print(f"\nEvidence: {result.path}  ({result.records} records)")
    print("See the flight:   python replay.py " + result.path)
    print("Try to change it: python tamper.py " + result.path)
    print("Or drop it on https://airblackbox.ai/verify")
    return 0


if __name__ == "__main__":
    sys.exit(main())
