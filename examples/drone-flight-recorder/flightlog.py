"""One flight, recorded end to end: decision -> command -> movement -> outcome.

A decision record says what the script chose. On its own that cannot show the
aircraft did it. FlightLog adds the rest and links it together:

    flight_start      which aircraft, which rules, which version of the script
    <a decision>      e.g. fly_to_waypoint, with the covenant's verdict
    command_sent      what was actually sent, pointing back at the decision
    telemetry_batch   a fingerprint of the next few position readings
    outcome_check     did the aircraft end up where the command said?
    flight_end        how it ended, with totals

Telemetry arrives many times a second, so readings are not signed one by one.
They are appended to attachments/telemetry.jsonl and every few readings one
record goes into the chain carrying the SHA-256 of exactly those lines. The
readings travel inside the evidence bundle; change one and its batch's
fingerprint no longer matches.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
import zipfile

TELEMETRY_FILE = "telemetry.jsonl"
TELEMETRY_MEMBER = f"attachments/{TELEMETRY_FILE}"


def _digest(lines: list[str]) -> str:
    return hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest()


class FlightLog:
    def __init__(self, rec, runs_dir: str, batch_size: int = 8):
        self.rec = rec
        self.flight_id = uuid.uuid4().hex[:12]
        self.batch_size = batch_size
        self._buffer: list[dict] = []
        self._last_command = ""
        self.readings = 0
        os.makedirs(os.path.join(runs_dir, "attachments"), exist_ok=True)
        self._path = os.path.join(runs_dir, "attachments", TELEMETRY_FILE)
        # A runs directory can hold several flights; line numbers carry on.
        self._next_line = 0
        if os.path.exists(self._path):
            with open(self._path) as f:
                self._next_line = sum(1 for _ in f)

    # -- telemetry ----------------------------------------------------------

    def sample(self, reading: dict) -> None:
        """Take one telemetry reading from the aircraft."""
        self._buffer.append(reading)
        self.readings += 1
        if len(self._buffer) >= self.batch_size:
            self.flush()

    def flush(self) -> None:
        """Write buffered readings out and put their fingerprint in the chain.

        Called before every other record, so the chain keeps the true order:
        nothing recorded after a batch happened before the readings in it.
        """
        if not self._buffer:
            return
        lines = [json.dumps(r, sort_keys=True) for r in self._buffer]
        with open(self._path, "a") as f:
            f.write("\n".join(lines) + "\n")
        first, last = self._next_line, self._next_line + len(lines) - 1
        self.rec.action(
            "telemetry_batch",
            f"{len(lines)} readings, t={self._buffer[0]['t']}s to {self._buffer[-1]['t']}s",
            flight_id=self.flight_id, first_line=first, last_line=last,
            sha256=_digest(lines), during_command=self._last_command)
        self._next_line = last + 1
        self._buffer = []

    # -- the linked records -------------------------------------------------

    def start(self, detail: str, **facts):
        return self._write("flight_start", detail, **facts)

    def decide(self, name: str, detail: str, **context):
        """Record a decision. Returns the covenant's verdict; the caller obeys it."""
        return self._write(name, detail, **context)

    def command(self, decision, command: str, **params):
        """Record what was sent to the aircraft because of `decision`."""
        described = ", ".join(f"{k}={v}" for k, v in params.items())
        sent = self._write("command_sent", f"{command}({described})",
                           command=command, params=params,
                           decided_by=decision.chain_hash, decision=decision.action)
        self._last_command = sent.chain_hash
        return sent

    def outcome(self, command, ok: bool, detail: str, **measured):
        """Record whether the aircraft did what `command` asked."""
        return self._write("outcome_check", detail, of_command=command.chain_hash,
                           result="as_commanded" if ok else "deviation", **measured)

    def finish(self, detail: str, **totals):
        return self._write("flight_end", detail, telemetry_readings=self.readings, **totals)

    def _write(self, name: str, detail: str, **context):
        self.flush()
        return self.rec.action(name, detail, flight_id=self.flight_id, **context)


def check_telemetry(bundle_path: str) -> list[str]:
    """Recompute every telemetry fingerprint in a bundle.

    Returns a list of problems, empty when every batch matches. The standard
    verifier already refuses a bundle whose attachment changed; this says
    *which* stretch of the flight was changed.
    """
    with zipfile.ZipFile(bundle_path) as z:
        records = [json.loads(line) for line in
                   z.read("records/actions.jsonl").decode().splitlines()]
        batches = [r for r in records if r.get("action") == "telemetry_batch"]
        if not batches:
            return []
        if TELEMETRY_MEMBER not in z.namelist():
            return [f"{len(batches)} telemetry batches are on record but {TELEMETRY_MEMBER} is missing"]
        lines = z.read(TELEMETRY_MEMBER).decode().splitlines()

    problems, covered = [], 0
    for r in batches:
        c = r["context"]
        chunk = lines[c["first_line"]:c["last_line"] + 1]
        expected = c["last_line"] - c["first_line"] + 1
        if len(chunk) != expected:
            problems.append(f"record {r['chain_seq']}: {expected} readings on record, "
                            f"{len(chunk)} present")
        elif _digest(chunk) != c["sha256"]:
            problems.append(f"record {r['chain_seq']} ({r['detail']}): readings were changed")
        covered += expected
    if len(lines) != covered:
        problems.append(f"{len(lines)} readings in the file, {covered} accounted for in the chain")
    return problems
