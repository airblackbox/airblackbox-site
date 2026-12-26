"""Read an arm job back out of its evidence file, step by step.

    python replay.py path/to/bundle.air-evidence

The grouping into decision -> command -> movement -> outcome is the drone
example's replay, unchanged. Only the one-line description of the movement
is the arm's own, because an arm's telemetry has different fields.
"""

from __future__ import annotations

import math
import sys

import _shared  # noqa: F401
import replay as flight_replay   # the drone example's replay.py


def movement(readings: list[dict], before: dict | None) -> str:
    """One line describing what a run of ARM telemetry readings shows."""
    if not readings:
        return "no readings: nothing needed to move"
    last = readings[-1]
    track = ([before] if before else []) + readings
    path = sum(math.dist((a["x"], a["y"], a["z"]), (b["x"], b["y"], b["z"]))
               for a, b in zip(track, track[1:]))
    start_t = before["t"] if before else readings[0]["t"] - 0.1
    parts = [f"{len(readings)} readings over {last['t'] - start_t:.1f} s"]
    parts.append(f"moved {path:.1f} cm to ({last['x']:.0f}, {last['y']:.0f}, {last['z']:.0f})"
                 if path >= 0.1 else "did not move")
    grip_before = before["grip_n"] if before else 0.0
    if last["grip_n"] != grip_before:
        parts.append(f"grip {grip_before:.0f} -> {last['grip_n']:.0f} N")
    seen = sum(1 for r in readings if r["person_in_zone"])
    if seen:
        parts.append(f"PERSON IN ZONE for {seen} of them")
    return ", ".join(parts)


if __name__ == "__main__":
    sys.exit(flight_replay.main(describe=movement, noun="JOB"))
