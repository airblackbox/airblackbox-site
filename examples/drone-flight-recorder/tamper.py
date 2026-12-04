"""Show that a flight record cannot be quietly rewritten.

    python tamper.py path/to/bundle.air-evidence

Makes a copy of the evidence file, rewrites one record in the copy the way
someone covering up an incident might (the early abort becomes a completed
mission), then runs the verifier on both. The original passes. The copy is
caught. The original file is never modified.
"""

from __future__ import annotations

import io
import json
import os
import sys
import zipfile

from air_blackbox.evidence_verify import VerificationFailure, verify_bundle

RECORDS = "records/actions.jsonl"


def rewrite(bundle: str, out_path: str) -> tuple[str, str]:
    """Write a doctored copy of `bundle` to `out_path`. Returns (before, after)
    for the one line that was changed."""
    src = zipfile.ZipFile(bundle)
    lines = src.read(RECORDS).decode().splitlines()
    records = [json.loads(line) for line in lines]

    # Prefer the abort: it is the record someone would most want gone.
    index = next((i for i, r in enumerate(records) if r.get("action") == "abort_mission"),
                 len(records) - 1)
    before = f"{records[index]['action']}: {records[index].get('detail', '')}"
    records[index]["action"] = "fly_to_waypoint"
    records[index]["detail"] = "all waypoints reached, mission completed as planned"
    after = f"{records[index]['action']}: {records[index]['detail']}"
    lines[index] = json.dumps(records[index], sort_keys=True)

    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as dst:
        for name in src.namelist():
            data = ("\n".join(lines) + "\n").encode() if name == RECORDS else src.read(name)
            dst.writestr(name, data)
    return before, after


def check(path: str) -> tuple[bool, str]:
    """(passed, one-line reason). The verifier's own report is discarded here;
    run `python -m air_blackbox.evidence_verify verify <file>` to read it."""
    try:
        summary = verify_bundle(path, out=io.StringIO())
    except VerificationFailure as e:
        return False, f"failed check {e.check}: {e.message}"
    return True, f"{summary.get('records', '?')} records, no alterations"


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print(__doc__)
        return 2
    bundle = args[0]
    doctored = os.path.splitext(bundle)[0] + ".TAMPERED.air-evidence"
    before, after = rewrite(bundle, doctored)

    ok_original, why_original = check(bundle)
    ok_doctored, why_doctored = check(doctored)

    print("Changed one record in a copy of the evidence file:")
    print(f"  was: {before}")
    print(f"  now: {after}\n")
    print(f"Original: {'VERIFIED' if ok_original else 'FAILED'} - {why_original}")
    print(f"Doctored: {'VERIFIED' if ok_doctored else 'CAUGHT'} - {why_doctored}")
    print(f"\nDoctored copy kept at: {doctored}")
    # Exit 0 only when the demo shows what it claims to show.
    return 0 if (ok_original and not ok_doctored) else 1


if __name__ == "__main__":
    sys.exit(main())
