"""Fly a waypoint mission and record every decision the script makes.

    python mission.py                 # simulated drone, asks you to approve the inspection
    python mission.py --approve yes   # no prompt
    python mission.py --tello         # a real Tello (needs: pip install djitellopy)

When it finishes it prints the path of a signed .air-evidence file. Drop that
file on https://airblackbox.ai/verify, or run tamper.py on it.

The script records; it does not intercept. Each rec.action(...) call returns
the covenant's verdict and the script is what honours it. That is the honest
shape of this demo: the record proves what the script decided and under
which rules, not that the aircraft could not have done otherwise.
"""

from __future__ import annotations

import argparse
import math
import os
import sys
from typing import Callable

import air_blackbox as air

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


def fly(drone, rec, approve: Callable[[str], bool], operator: str,
        mission=MISSION, say=print) -> dict:
    """Run the mission. Returns a small summary for callers and tests."""
    visited, refused, aborted = [], [], False
    known_source = drone.position_source

    def drain_for(metres: float) -> float:
        return metres * getattr(drone, "drain_pct_per_m", 0.5)

    rec.action(
        "preflight_check", f"battery {drone.battery_pct:.0f}%, position source {known_source}",
        battery_pct=round(drone.battery_pct, 1), position_source=known_source)
    if drone.battery_pct < MIN_TAKEOFF_PCT:
        rec.action("abort_mission",
                   f"battery {drone.battery_pct:.0f}% is below the {MIN_TAKEOFF_PCT:.0f}% needed to take off",
                   battery_pct=round(drone.battery_pct, 1), reason="battery_below_takeoff_minimum")
        say("Not taking off: battery too low.")
        return {"visited": visited, "refused": refused, "aborted": True, "took_off": False}

    rec.action("take_off", "climbing to 10 m")
    drone.take_off(10.0)
    say("Airborne.")

    for name, x, y in mission:
        # 1. Has the position source changed since we last looked?
        source = drone.position_source
        if source != known_source:
            rec.action("switch_position_source",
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
            rec.action("abort_mission",
                       f"battery {drone.battery_pct:.0f}% cannot cover '{name}' and the trip home "
                       f"with a {RESERVE_PCT:.0f}% reserve (needs {needed:.0f}%)",
                       battery_pct=round(drone.battery_pct, 1), needed_pct=round(needed, 1),
                       skipped_waypoint=name, reason="battery_reserve")
            say(f"Aborting before '{name}': battery {drone.battery_pct:.0f}%, needs {needed:.0f}%.")
            aborted = True
            break

        # 3. Is the waypoint allowed? The covenant decides; the script obeys.
        verdict = rec.action("fly_to_waypoint", f"'{name}' at ({x}, {y})",
                             waypoint=name, distance_from_home_m=round(home_after, 1),
                             position_source=known_source)
        if not verdict.allowed:
            refused.append(name)
            say(f"Refused '{name}': {home_after:.0f} m from home is outside the geofence.")
            continue
        drone.fly_to(x, y)
        visited.append(name)
        say(f"Reached '{name}'. Battery {drone.battery_pct:.0f}%.")

        # 4. The one step a person has to approve.
        if name == INSPECT_AT:
            ask = rec.action("descend_for_inspection", f"descend to 3 m over '{name}'",
                             waypoint=name, target_altitude_m=3)
            if ask.decision == "require_approval" and approve(
                    f"Descend to 3 m over '{name}' for a close look?"):
                rec.action("human_approval",
                           f"descend_for_inspection over '{name}', approved by {operator}",
                           human_reviewer=operator, decision_type="approve")
                drone.descend(7.0)
                drone.climb(7.0)
                say(f"Inspected '{name}', approved by {operator}.")
            else:
                rec.action("skip_inspection",
                           f"descend_for_inspection over '{name}' was not approved by {operator}",
                           human_reviewer=operator, decision_type="decline")
                say(f"Skipped the inspection of '{name}'.")

    rec.action("return_to_home", f"from {drone.position}, battery {drone.battery_pct:.0f}%",
               battery_pct=round(drone.battery_pct, 1), mission_completed=not aborted)
    drone.fly_to(0, 0)
    rec.action("land", f"landed at home with battery {drone.battery_pct:.0f}%",
               battery_pct=round(drone.battery_pct, 1))
    drone.land()
    say(f"Landed. Battery {drone.battery_pct:.0f}%.")
    return {"visited": visited, "refused": refused, "aborted": aborted, "took_off": True}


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

    with air.record("survey-drone", runs_dir=args.runs_dir,
                    covenant=os.path.join(HERE, "covenant.yaml"),
                    anchor=not args.no_anchor) as rec:
        summary = fly(drone, rec, approve, args.operator)

    print(f"\nVisited: {', '.join(summary['visited']) or 'nothing'}")
    if summary["refused"]:
        print(f"Refused by the covenant: {', '.join(summary['refused'])}")
    if rec.last_export_note:
        print(f"Timestamp: {rec.last_export_note}")
    print(f"\nEvidence: {rec.bundle_path}")
    print("Check it at https://airblackbox.ai/verify or run: python tamper.py " + str(rec.bundle_path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
