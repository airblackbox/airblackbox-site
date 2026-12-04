# Drone flight recorder

A small drone flies a waypoint mission, and the whole flight is recorded from
start to finish: each decision, the command it led to, how the drone actually
moved, and whether it ended up where it was told. It all goes into an AIR
Blackbox chain as it happens, and the flight ends with a signed
`.air-evidence` file anyone can check at <https://airblackbox.ai/verify>.

This is a demonstration of the recording idea on something you can film. It is
not a flight-safety system and it has not been tested on a real aircraft yet.

## Run it (no drone needed)

```bash
pip install "air-blackbox>=1.17.0,<2"
python mission.py
```

The simulated flight always goes the same way, so each kind of decision shows up:

| What happens | What is recorded |
|---|---|
| Battery and position source checked before take-off | `preflight_check` |
| A waypoint 39 m out, past the 30 m geofence | `fly_to_waypoint`, refused by the covenant, status `blocked` |
| A close look at the tank needs a person to say yes | `descend_for_inspection` (needs approval), then `human_approval` or `skip_inspection`, naming you |
| GPS drops out mid-flight | `switch_position_source`, gps to dead reckoning |
| A gust leaves the drone 1.6 m short of a waypoint | `outcome_check` with result `deviation`, then `correct_position` |
| Not enough battery for the last waypoint plus the trip home | `abort_mission`, with the numbers |
| Home and down | `return_to_home`, `land` |

The rules are in [`covenant.yaml`](covenant.yaml). Its hash is stamped into
every record, so the evidence shows which rules were in force.

## How one step is recorded

A decision on its own cannot show the aircraft did it. So every step is four
linked records ([`flightlog.py`](flightlog.py)):

| Record | Answers | Linked by |
|---|---|---|
| the decision, e.g. `fly_to_waypoint` | What did the script choose, under which rules? | |
| `command_sent` | What was actually sent to the aircraft? | points at the decision |
| `telemetry_batch` | How did the aircraft move? | points at the command |
| `outcome_check` | Did it end up where it was told? | points at the command |

A `flight_start` record opens the flight (aircraft, operator, the hash of the
mission script, the rules in force) and a `flight_end` record closes it.

Telemetry arrives many times a second, so readings are not signed one by one.
They are stored in `attachments/telemetry.jsonl` inside the bundle, and every
eight readings one record goes into the chain carrying the SHA-256 of exactly
those lines.

The simulated flight includes a gust that leaves the drone 1.6 m short of one
waypoint. The outcome check catches it, the script decides to command the
waypoint again (`correct_position`), and the second attempt arrives. That is
the difference between "the software was told to stop and did not" and "the
software was never told".

## Read the flight back

```bash
python replay.py air-runs/bundle-....air-evidence
```

Prints each decision with the command sent, a summary of the movement from the
telemetry, and the outcome. It verifies the file first and refuses to replay
one that fails.

## Then try to rewrite history

```bash
python tamper.py air-runs/bundle-....air-evidence
```

Makes two doctored copies and verifies each:

1. **A decision is rewritten.** The early abort becomes "mission completed as
   planned".
2. **The movement is rewritten, the decisions left alone.** The telemetry is
   edited to say the drone never came down for the inspection.

The original passes. Both copies are caught, by this script and by the page at
/verify, and for the second one the script names which stretch of the flight
was changed.

## Fly a real Tello

```bash
pip install djitellopy
python mission.py --tello
```

Connect your laptop to the Tello's Wi-Fi first. **The Tello adapter in
`drone.py` has not been flown yet.** It was written from the library's
documented interface. Fly indoors, in a clear room.

Two things differ from the simulator:

- A Tello has no GPS. It holds position with a downward camera and cannot
  report where it is, so the adapter tracks position by adding up the moves it
  commanded. The mission's distances are scaled down (1 m becomes 10 cm).
- It reports one telemetry reading per completed move, not a stream.
- The battery check uses a rough drain estimate, so the early abort may not
  trigger. Start the flight on a part-used battery if you want to see it.

## What this does and does not show

- **It records; it does not intercept.** The script asks the covenant and then
  obeys the answer. The evidence proves what the script decided and under
  which rules. It does not prove the aircraft could not have done otherwise.
- **The telemetry is what the aircraft reported, not what happened.** The
  record proves the readings were not changed afterwards. A faulty sensor is
  recorded faithfully as a wrong number. On a Tello the horizontal position is
  what was commanded, not measured, so its outcome checks only mean something
  for altitude.
- **The script runs on a laptop.** Real unmanned systems make decisions in
  embedded software on the aircraft, often offline. That is a different
  integration from this one.
- **The evidence format still speaks recruiting.** The bundle lists a Colorado
  hiring-law framework and the verify page labels a count "decisions about
  people", because that is where the format started. Nothing is wrong with the
  signatures or the chain, but the wording does not fit a drone yet.
- **Without network access there is no external timestamp.** The bundle says so
  and the verifier reports it as unwitnessed. Run with a connection for an
  anchored export.

## Tests

```bash
python -m pytest tests/test_drone_demo.py
```
