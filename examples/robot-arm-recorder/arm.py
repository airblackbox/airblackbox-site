"""A simulated parts-handling robot arm.

Deterministic: no hardware, no randomness, the same job every run. Positions
are centimetres from the arm's base. It moves in tenth-of-a-second steps and
reports a telemetry reading after each one to `on_sample`, ten a second.

The scenario is scripted so the interesting things always happen:
  - the first grip on the part named in `slips_on` reads too weak to hold it;
  - a person walks into the arm's zone partway through the job, and the arm's
    own safety stop halts it mid-move, before the job script decides anything.
"""

from __future__ import annotations

import math


class SimArm:
    STEP_S = 0.1
    SPEED_CM_S = 40.0
    HOME = (0.0, 0.0, 30.0)

    def __init__(self, slips_on: str | None = "B",
                 person_enters_at_tick: int | None = 131, person_stays_ticks: int = 15):
        self.x, self.y, self.z = self.HOME
        self.grip_n = 0.0           # force the gripper reports, newtons
        self.holding: str | None = None
        self.slips_on = slips_on
        self.person_enters_at_tick = person_enters_at_tick
        self.person_stays_ticks = person_stays_ticks
        self.ticks = 0
        self.on_sample = None       # set by the caller to receive telemetry

    @property
    def person_in_zone(self) -> bool:
        """The light curtain around the arm: is someone inside it right now?"""
        start = self.person_enters_at_tick
        return start is not None and start <= self.ticks < start + self.person_stays_ticks

    def _tick(self) -> None:
        self.ticks += 1
        if self.on_sample:
            self.on_sample({"t": round(self.ticks * self.STEP_S, 1),
                            "x": round(self.x, 1), "y": round(self.y, 1), "z": round(self.z, 1),
                            "grip_n": self.grip_n, "holding": self.holding,
                            "person_in_zone": self.person_in_zone})

    def move_to(self, x: float, y: float, z: float) -> bool:
        """Move in a straight line. Returns False if the safety stop cut the
        move short because someone entered the zone."""
        per_step = self.SPEED_CM_S * self.STEP_S
        while True:
            dx, dy, dz = x - self.x, y - self.y, z - self.z
            left = math.sqrt(dx * dx + dy * dy + dz * dz)
            if left < 1e-9:
                return True
            if self.person_in_zone:
                return False                      # hardware stop: no step taken
            scale = min(1.0, per_step / left)
            self.x += dx * scale
            self.y += dy * scale
            self.z += dz * scale
            self._tick()

    def hold(self) -> int:
        """Stay still until the zone is clear. Returns how many steps it waited."""
        waited = 0
        while self.person_in_zone:
            self._tick()
            waited += 1
        return waited

    def close_gripper(self, part: str, force_n: float = 10.0) -> None:
        for _ in range(3):
            self._tick()
        if part == self.slips_on:
            self.slips_on = None                  # only the first attempt slips
            self.grip_n = 2.0
        else:
            self.grip_n = force_n
            self.holding = part
        self._tick()

    def open_gripper(self) -> None:
        for _ in range(3):
            self._tick()
        self.grip_n = 0.0
        self.holding = None
        self._tick()
