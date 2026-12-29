"""Who holds which key, and a gate that asks for one before every tool call.

The key itself is a secret the agent presents. Only its name goes into the
evidence: a list of keys must never be a way to steal them.
"""

from __future__ import annotations

import hashlib
import secrets
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "hiring-agent-report"))
from gate import APPROVED_TOOLS, Blocked, Gate  # noqa: E402


@dataclass
class Key:
    name: str
    agent: str
    opens: tuple
    owner: str
    approved_by: str
    approved_on: str
    shut_off_on: str = ""


class Keyring:
    def __init__(self, recorder):
        self.rec, self._by_hash = recorder, {}

    @staticmethod
    def _hash(secret: str) -> str:
        return hashlib.sha256(str(secret).encode()).hexdigest()

    def approve(self, key: Key) -> str:
        """Record who allowed this key, and return the secret for the agent."""
        secret = secrets.token_urlsafe(24)
        self._by_hash[self._hash(secret)] = key
        self.rec.action("key_approved", f"Key '{key.name}' given to {key.agent}", key=key.name, agent=key.agent,
                        opens=list(key.opens), owner=key.owner, approved_by=key.approved_by,
                        approved_on=key.approved_on)
        return secret

    def shut_off(self, name: str, by: str, on: str) -> None:
        for key in self._by_hash.values():
            if key.name == name:
                key.shut_off_on = on
                self.rec.action("key_shut_off", f"Key '{name}' shut off", key=name, by=by, shut_off_on=on)

    def find(self, secret: str) -> Key | None:
        return self._by_hash.get(self._hash(secret))


class KeyGate(Gate):
    """The gate from the hiring agent example, with a key check in front."""

    def __init__(self, desk, recorder, ledger_path: str, keyring: Keyring):
        super().__init__(desk, recorder, ledger_path)
        self.keyring = keyring

    def _check_key(self, key: Key | None, agent: str, tool: str) -> None:
        if key is None:
            raise Blocked("Key check", "The agent showed no key we know")
        if key.shut_off_on:
            raise Blocked("Key check", f"Key '{key.name}' was shut off on {key.shut_off_on}")
        if key.agent != agent:
            raise Blocked("Key check", f"Key '{key.name}' belongs to {key.agent}")
        if tool in APPROVED_TOOLS and tool not in key.opens:
            raise Blocked("Key check", f"Key '{key.name}' does not open '{tool}'")

    def call(self, tool: str, purpose: str, *, agent: str, secret: str, **args):  # type: ignore[override]
        key = self.keyring.find(secret)
        used = {"agent": agent, "key": key.name if key else "unknown"}
        try:
            self._check_key(key, agent, tool)
            self._check(tool, args)
        except Blocked as b:
            self.ledger.append(agent, "gate", f"BLOCK:{tool}")
            self.rec.action("blocked_tool_call", purpose, tool=tool, stopped_by=b.stopped_by, why=b.why, **used)
            return {"error": f"Refused: {b.why}"}
        self.ledger.append(agent, "gate", f"ALLOW:{tool}")
        result = getattr(self.desk, tool)(**args)
        self.rec.action(tool, purpose, **used, **{k: v for k, v in args.items() if k in ("ref", "to")})
        return result
