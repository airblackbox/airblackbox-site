"""Show that a flight record cannot be quietly rewritten.

    python tamper.py path/to/bundle.air-evidence

Makes two doctored copies of the evidence file, the way someone covering up
an incident might, and runs the verifier on each:

  1. a decision is rewritten: the early abort becomes a completed mission;
  2. the decisions are left alone and the movement is rewritten: the
     telemetry is edited to say the drone never came down.

The original passes. Both copies are caught. The original is never modified.
"""

from __future__ import annotations

import io
import json
import os
import sys
import zipfile

from air_blackbox.evidence_verify import VerificationFailure, verify_bundle

from flightlog import TELEMETRY_MEMBER, check_telemetry

RECORDS = "records/actions.jsonl"


def _copy_with(bundle: str, out_path: str, member: str, new_text: str) -> None:
    src = zipfile.ZipFile(bundle)
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as dst:
        for name in src.namelist():
            dst.writestr(name, new_text.encode() if name == member else src.read(name))


# The decision someone would most want gone, and what they would put there.
DRONE_COVER_UP = ("abort_mission", "fly_to_waypoint",
                  "all waypoints reached, mission completed as planned")


def rewrite(bundle: str, out_path: str, cover_up=DRONE_COVER_UP) -> tuple[str, str]:
    """Write a copy of `bundle` with one DECISION changed. Returns (before,
    after) for the record that was changed. `cover_up` is (action to find,
    action to put in its place, detail to put in its place)."""
    target, new_action, new_detail = cover_up
    lines = zipfile.ZipFile(bundle).read(RECORDS).decode().splitlines()
    records = [json.loads(line) for line in lines]

    index = next((i for i, r in enumerate(records) if r.get("action") == target),
                 len(records) - 1)
    before = f"{records[index]['action']}: {records[index].get('detail', '')}"
    records[index]["action"] = new_action
    records[index]["detail"] = new_detail
    after = f"{records[index]['action']}: {records[index]['detail']}"
    lines[index] = json.dumps(records[index], sort_keys=True)
    _copy_with(bundle, out_path, RECORDS, "\n".join(lines) + "\n")
    return before, after


def hide_the_descent(readings: list[dict]) -> tuple[str, str]:
    """Edit drone readings in place so it never came down mid-flight.
    Returns (before, after) for the reading changed."""
    cruise = max(r["alt_m"] for r in readings)
    # Look only at the middle of the flight, away from take-off and landing.
    quarter = len(readings) // 4
    low = min(range(quarter, len(readings) - quarter), key=lambda i: readings[i]["alt_m"])
    if readings[low]["alt_m"] < cruise:
        before = f"t={readings[low]['t']}s altitude {readings[low]['alt_m']} m"
        i = low
        while i >= 0 and readings[i]["alt_m"] < cruise:              # back up the descent
            readings[i]["alt_m"] = cruise
            i -= 1
        i = low + 1
        while i < len(readings) and readings[i]["alt_m"] < cruise:   # and the climb out
            readings[i]["alt_m"] = cruise
            i += 1
        return before, f"t={readings[low]['t']}s altitude {readings[low]['alt_m']} m"
    # This flight never came down mid-mission. Move it sideways instead.
    before = f"t={readings[low]['t']}s position ({readings[low]['x']}, {readings[low]['y']})"
    readings[low]["x"] = round(readings[low]["x"] + 5.0, 2)
    return before, f"t={readings[low]['t']}s position ({readings[low]['x']}, {readings[low]['y']})"


def rewrite_telemetry(bundle: str, out_path: str, edit=hide_the_descent) -> tuple[str, str]:
    """Write a copy of `bundle` with the MOVEMENT changed and every decision
    left alone. `edit` changes the readings in place and returns (before,
    after) describing what it did."""
    lines = zipfile.ZipFile(bundle).read(TELEMETRY_MEMBER).decode().splitlines()
    readings = [json.loads(line) for line in lines]
    before, after = edit(readings)
    _copy_with(bundle, out_path, TELEMETRY_MEMBER,
               "\n".join(json.dumps(r, sort_keys=True) for r in readings) + "\n")
    return before, after


def check(path: str) -> tuple[bool, str]:
    """(passed, one-line reason). The verifier's own report is discarded here;
    run `python -m air_blackbox.evidence_verify verify <file>` to read it."""
    try:
        summary = verify_bundle(path, out=io.StringIO())
    except VerificationFailure as e:
        return False, f"failed check {e.check}: {e.message}"
    problems = check_telemetry(path)
    if problems:
        return False, "telemetry fingerprints: " + "; ".join(problems)
    return True, f"{summary.get('records', '?')} records, no alterations"


def main(argv=None, cover_up=DRONE_COVER_UP, edit=hide_the_descent) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print(__doc__)
        return 2
    bundle = args[0]
    stem = os.path.splitext(bundle)[0]
    has_telemetry = TELEMETRY_MEMBER in zipfile.ZipFile(bundle).namelist()

    ok_original, why_original = check(bundle)
    print(f"Original file: {'VERIFIED' if ok_original else 'FAILED'} - {why_original}\n")
    caught_all = True

    doctored = stem + ".TAMPERED-decision.air-evidence"
    before, after = rewrite(bundle, doctored, cover_up)
    ok, why = check(doctored)
    caught_all &= not ok
    print("1. Rewrote a DECISION in a copy:")
    print(f"     was: {before}\n     now: {after}")
    print(f"   {'NOT CAUGHT' if ok else 'CAUGHT'} - {why}\n")

    if has_telemetry:
        doctored = stem + ".TAMPERED-movement.air-evidence"
        before, after = rewrite_telemetry(bundle, doctored, edit)
        ok, why = check(doctored)
        caught_all &= not ok
        located = check_telemetry(doctored)
        print("2. Left every decision alone and rewrote the MOVEMENT in another copy:")
        print(f"     was: {before}\n     now: {after}")
        print(f"   {'NOT CAUGHT' if ok else 'CAUGHT'} - {why}")
        for problem in located:
            print(f"   where: {problem}")
        print()

    print(f"Doctored copies kept beside the original: {os.path.dirname(os.path.abspath(bundle))}")
    # Exit 0 only when the demo shows what it claims to show.
    return 0 if (ok_original and caught_all) else 1


if __name__ == "__main__":
    sys.exit(main())
