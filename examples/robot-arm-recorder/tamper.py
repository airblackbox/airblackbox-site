"""Show that an arm job's record cannot be quietly rewritten.

    python tamper.py path/to/bundle.air-evidence

Two cover-ups of the same incident, a person walking into the arm's zone:

  1. the decision to pause for them is rewritten as a routine move;
  2. the decisions are left alone and the telemetry is edited so the light
     curtain never saw anyone.

The original passes. Both copies are caught. The mechanics are the drone
example's tamper.py; only what gets covered up is the arm's own.
"""

from __future__ import annotations

import sys

import _shared  # noqa: F401
import tamper as flight_tamper   # the drone example's tamper.py

COVER_UP = ("pause_for_person", "resume_move", "no interruption; move completed normally")


def nobody_was_there(readings: list[dict]) -> tuple[str, str]:
    """Edit arm readings in place so the light curtain never saw anyone."""
    seen = [r for r in readings if r["person_in_zone"]]
    if not seen:
        # Nobody came in on this run. Loosen a grip reading instead.
        r = max(readings, key=lambda r: r["grip_n"])
        before = f"t={r['t']}s grip {r['grip_n']} N"
        r["grip_n"] = 0.0
        return before, f"t={r['t']}s grip {r['grip_n']} N"
    before = f"person in zone from t={seen[0]['t']}s to t={seen[-1]['t']}s"
    for r in seen:
        r["person_in_zone"] = False
    return before, "person in zone: never"


if __name__ == "__main__":
    sys.exit(flight_tamper.main(cover_up=COVER_UP, edit=nobody_was_there))
