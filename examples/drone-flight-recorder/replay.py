"""Read a flight back out of its evidence file, step by step.

    python replay.py path/to/bundle.air-evidence

For each decision it shows the command that followed, how the drone actually
moved while carrying it out (from the telemetry in the bundle), and whether
it ended up where it was told. The file is verified first; a file that fails
is not replayed, because its story cannot be trusted.
"""

from __future__ import annotations

import io
import json
import math
import sys
import zipfile

from air_blackbox.evidence_verify import VerificationFailure, verify_bundle

from flightlog import TELEMETRY_MEMBER, check_telemetry

BOOKKEEPING = {"command_sent", "telemetry_batch", "outcome_check", "flight_start", "flight_end"}


def load(bundle: str):
    with zipfile.ZipFile(bundle) as z:
        records = [json.loads(line) for line in
                   z.read("records/actions.jsonl").decode().splitlines()]
        readings = ([json.loads(line) for line in z.read(TELEMETRY_MEMBER).decode().splitlines()]
                    if TELEMETRY_MEMBER in z.namelist() else [])
    return records, readings


GROUND = {"t": 0.0, "x": 0.0, "y": 0.0, "alt_m": 0.0}


def movement(readings: list[dict], before: dict | None) -> str:
    """One line describing what a run of DRONE telemetry readings shows.

    `before` is the last reading from before the command, so the first step
    of the move is counted rather than lost. None means there was none: the
    drone was on the ground.

    This is the one machine-specific part of the replay. Another machine
    passes its own function to main(describe=...).
    """
    if not readings:
        return "no telemetry"
    before = before or GROUND
    last = readings[-1]
    track = [before] + readings
    path = sum(math.hypot(b["x"] - a["x"], b["y"] - a["y"]) for a, b in zip(track, track[1:]))
    parts = [f"{len(readings)} readings over {last['t'] - before['t']:.1f} s"]
    if path >= 0.1:
        parts.append(f"moved {path:.1f} m to ({last['x']:.1f}, {last['y']:.1f})")
    if abs(last["alt_m"] - before["alt_m"]) >= 0.1:
        parts.append(f"altitude {before['alt_m']:.1f} -> {last['alt_m']:.1f} m")
    parts.append(f"battery now {last['battery_pct']:.0f}%")
    sources = [r["source"] for r in readings]
    if len(set(sources)) > 1:
        parts.append(f"position source {sources[0]} -> {sources[-1]}")
    return ", ".join(parts)


def steps(records: list[dict], readings: list[dict], flight_id: str) -> list[dict]:
    """Group one flight's records into decision -> command -> movement -> outcome."""
    mine = [r for r in records if (r.get("context") or {}).get("flight_id") == flight_id]
    by_hash = {r["chain_hash"]: r for r in mine}
    out, by_decision = [], {}
    for r in mine:
        action, ctx = r["action"], r.get("context") or {}
        if action not in BOOKKEEPING:
            step = {"decision": r, "commands": []}
            by_decision[r["chain_hash"]] = step
            out.append(step)
        elif action == "command_sent":
            cmd = {"record": r, "readings": [], "before": None, "first_batch": True, "outcome": None}
            by_hash[r["chain_hash"]]["_cmd"] = cmd
            by_decision[ctx["decided_by"]]["commands"].append(cmd)
        elif action == "telemetry_batch" and ctx.get("during_command") in by_hash:
            cmd = by_hash[ctx["during_command"]]["_cmd"]
            if cmd["first_batch"]:
                cmd["before"] = readings[ctx["first_line"] - 1] if ctx["first_line"] else None
                cmd["first_batch"] = False
            cmd["readings"] += readings[ctx["first_line"]:ctx["last_line"] + 1]
        elif action == "outcome_check":
            by_hash[ctx["of_command"]]["_cmd"]["outcome"] = r
    return out


def main(argv=None, describe=movement, noun: str = "FLIGHT") -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print(__doc__)
        return 2
    bundle = args[0]
    try:
        verify_bundle(bundle, out=io.StringIO())
    except VerificationFailure as e:
        print(f"NOT REPLAYED - the file failed verification (check {e.check}): {e.message}")
        return 1
    problems = check_telemetry(bundle)
    if problems:
        print("NOT REPLAYED - the telemetry does not match its fingerprints:")
        for p in problems:
            print(f"  {p}")
        return 1

    records, readings = load(bundle)
    starts = [r for r in records if r["action"] == "flight_start"]
    if not starts:
        print("No flight_start record in this file.")
        return 1
    for start in starts:
        fid = start["context"]["flight_id"]
        end = next((r for r in records if r["action"] == "flight_end"
                    and r["context"]["flight_id"] == fid), None)
        print(f"{noun} {fid}   {start['detail']}")
        print(f"  started {start['timestamp'][:19]}Z, script {start['context']['script_sha256'][:12]}, "
              f"rules {start.get('covenant_hash', '')[:12]}\n")
        # Print in the order things happened. A command usually follows its
        # decision directly, but not always: an interrupted step is finished
        # after the decisions that dealt with the interruption.
        events = []
        for n, step in enumerate(steps(records, readings, fid), 1):
            events.append((step["decision"]["chain_seq"], n, step, None))
            events += [(cmd["record"]["chain_seq"], n, step, cmd) for cmd in step["commands"]]
        current = None
        for _, n, step, cmd in sorted(events, key=lambda e: e[0]):
            d = step["decision"]
            if cmd is None:
                verdict = {"permit": "allowed", "forbid": "REFUSED",
                           "require_approval": "needs a person"}[d["covenant_decision"]]
                print(f"{n:>2}. {d['action']}  [{verdict}]  {d['detail']}")
                current = n
                continue
            if n != current:
                print(f"    (back to step {n}, {d['action']})")
                current = n
            print(f"      sent    {cmd['record']['detail']}")
            print(f"      moved   {describe(cmd['readings'], cmd['before'])}")
            o = cmd["outcome"]
            if o:
                mark = "ok  " if o["context"]["result"] == "as_commanded" else "FAIL"
                print(f"      {mark}    {o['detail']}")
        if end:
            print(f"\n  ENDED: {end['detail']}")
            print(f"  {end['context']['telemetry_readings']} telemetry readings, "
                  f"{end['context'].get('deviations', 0)} command(s) not carried out as sent\n")
        else:
            print("\n  NO flight_end RECORD - the recording stopped before the machine did.\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
