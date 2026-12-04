# Robot arm recorder

The [drone flight recorder](../drone-flight-recorder/) again, on a different
machine. A robot arm moves four parts from a tray to fixtures, and the whole
job is recorded: each decision, the command it led to, how the arm actually
moved, and whether it ended up where it was told.

This example exists to test one claim: **the recording layer is not about
drones.** It imports `flightlog.py` from the drone example and does not change
a line of it.

It is a simulation only. There is no adapter for a real arm.

## Run it

```bash
pip install "air-blackbox>=1.17.0,<2"
python job.py
python replay.py air-runs/bundle-....air-evidence
python tamper.py air-runs/bundle-....air-evidence
```

| What happens | What is recorded |
|---|---|
| The first grip on part B reads 2 N, too weak to hold it | `outcome_check` with result `deviation`, then `retry_grip` |
| Fixture C is in a zone people also work in | `enter_shared_zone` (needs approval), then `human_approval` naming you, or `return_part` |
| Someone walks into the zone while the arm is moving | the arm's safety stop halts it; `outcome_check` shows it stopped short; then `pause_for_person`, a `hold` command, and `resume_move` |
| Fixture D is 67 cm out, beyond the 60 cm limit | `place_part`, refused by the covenant, then `return_part` |

The person walking in is the case worth looking at. The arm's own safety stop
acts first; the job script only finds out when its move returns unfinished.
The record keeps that order: the failed outcome comes before the decision to
pause. Telemetry shows the light curtain tripping and the arm holding still.

`tamper.py` tries to cover that incident up twice: once by rewriting the pause
as a routine move, once by leaving every decision alone and editing the
telemetry so the light curtain never saw anyone. Both are caught.

## What carried over from the drone, and what did not

Unchanged:

- `flightlog.py`, the whole recording layer: linking decision to command to
  telemetry to outcome, batching and fingerprinting readings, checking them.
- The evidence format, both verifiers, and the covenant rule format.
- The grouping logic in `replay.py` and the mechanics of `tamper.py`.

Needed per machine:

- The machine itself (`arm.py`) and the script that decides what it does
  (`job.py`), with its own covenant.
- One function that describes a stretch of telemetry in a sentence, because
  an arm reports grip force where a drone reports altitude.
- What a cover-up looks like for this machine.

What the drone assumptions turned out to be:

- **Names.** The layer writes `flight_start`, `flight_end` and `flight_id` for
  a machine that does not fly. Renaming them would change the record format,
  so they are left alone here and noted.
- **Replay order.** The drone never has a step interrupted and finished
  later, so its replay printed commands under their decision. The arm does
  (a grip decided before a safety stop happens after it), so the replay now
  prints in the order things happened. That change is in the drone example's
  `replay.py` and applies to both.
- **Rate.** The drone sends two readings a second; this arm sends ten. Only
  the batch size changed. A real arm at a thousand a second, or anything
  with cameras, has not been tried.

## Limits

The same as the drone example: the script records and obeys rather than
intercepts, the telemetry is what the machine reported rather than what
happened, and everything runs in one process on a laptop.

## Tests

```bash
python -m pytest tests/test_arm_demo.py
```
