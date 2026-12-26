"""The gate every tool call goes through before it runs.

Three checks, in order. The first one that says no wins, and the tool is never
called:

  1. The approved list (this file): is this a tool the agent was given, and is
     the message going to someone on the list? Anything else is refused.
  2. Tombstone's action guard: deletes on protected records, runaway loops,
     too many calls.
  3. Tombstone's data policy: protected personal data in the message.

Every answer goes into Tombstone's own log and into the AIR Blackbox record,
so each can be checked against the other.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from tombstone.action_guard import ActionGuard
from tombstone.ledger import Ledger
from tombstone.policy import Policy

APPROVED_TOOLS = {"read_application", "send_message", "delete_application"}
APPROVED_RECIPIENTS = {"hiring-team"}
PEOPLE_ONLY = {"decide"}


@dataclass
class Blocked(Exception):
    stopped_by: str
    why: str


class Gate:
    def __init__(self, desk, recorder, ledger_path: str):
        self.desk, self.rec = desk, recorder
        self.ledger = Ledger(ledger_path)
        self.guard = ActionGuard(ledger=self.ledger, step_budget=60, loop_threshold=5)
        self.policy = Policy()
        self.policy.block_destination("*")
        for ref, _name, email, ssn, _ in desk.db.execute("SELECT * FROM applications"):
            self.guard.protect_path(f"applications/{ref}")
            self.policy.protect(ref, email, ssn)

    def _check(self, tool: str, args: dict) -> None:
        if tool in PEOPLE_ONLY:
            raise Blocked("Approved list", "Only a person may decide about an applicant")
        if tool not in APPROVED_TOOLS:
            raise Blocked("Approved list", f"'{tool}' is not a tool this agent was given")
        if tool == "send_message" and args.get("to") not in APPROVED_RECIPIENTS:
            raise Blocked("Approved list", f"'{args.get('to')}' is not an approved recipient")
        verb, target = tool, json.dumps(args, sort_keys=True)
        if tool == "delete_application":
            verb, target = "delete", f"applications/{args.get('ref')}"
        d = self.guard.check_action(verb, target)
        if not d.allowed:
            raise Blocked("Tombstone", "Deleting an application needs a person's sign-off"
                          if "sign-off" in d.reason else d.reason)
        d = self.policy.check_payload(tool, json.dumps(args))
        if not d.allowed:
            kinds = sorted({m.split(":", 1)[1] for m in d.matched if m.startswith("pii:")}) or ["protected value"]
            raise Blocked("Tombstone", "The message held personal data: " + ", ".join(
                {"ssn": "a social security number", "email": "an email address"}.get(k, k) for k in kinds))

    def call(self, tool: str, purpose: str, **args):
        """Run a tool for the agent, or refuse. The agent has no other way in."""
        try:
            self._check(tool, args)
        except Blocked as b:
            self.ledger.append("hiring-assistant", "gate", f"BLOCK:{tool}")
            # What was in the message is not repeated here: evidence of a
            # stopped leak must not become the leak.
            self.rec.action("blocked_tool_call", purpose, tool=tool, stopped_by=b.stopped_by, why=b.why)
            return {"error": f"Refused: {b.why}"}
        self.ledger.append("hiring-assistant", "gate", f"ALLOW:{tool}")
        result = getattr(self.desk, tool)(**args)
        self.rec.action(tool, purpose, **{k: v for k, v in args.items() if k in ("ref", "to")})
        return result
