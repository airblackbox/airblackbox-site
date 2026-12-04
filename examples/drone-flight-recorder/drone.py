"""The two drones the mission script can fly.

Both expose the same small interface, so mission.py does not know or care
which one it has:

    take_off()  fly_to(x, y)  descend(metres)  climb(metres)  land()
    battery_pct  position  position_source

SimDrone is a deterministic simulator: no hardware, no randomness, the same
flight every run. TelloDrone drives a real Ryze/DJI Tello over Wi-Fi.
"""

from __future__ import annotations

import math


class SimDrone:
    """A flat-world simulated drone. Distances are metres, home is (0, 0).

    The scenario is scripted so the interesting decisions always happen:
    the primary position source drops out after `gps_fails_after_m` metres
    flown, and the battery drains fast enough that the last leg of the
    default mission is not affordable.
    """

    def __init__(self, battery_pct: float = 100.0, drain_pct_per_m: float = 0.9,
                 gps_fails_after_m: float | None = 35.0):
        self.x = self.y = 0.0
        self.altitude_m = 0.0
        self.battery_pct = battery_pct
        self.drain_pct_per_m = drain_pct_per_m
        self.gps_fails_after_m = gps_fails_after_m
        self.flown_m = 0.0
        self.airborne = False

    @property
    def position(self) -> tuple[float, float]:
        return (round(self.x, 1), round(self.y, 1))

    @property
    def position_source(self) -> str:
        """What the drone is navigating by right now."""
        if self.gps_fails_after_m is not None and self.flown_m >= self.gps_fails_after_m:
            return "dead_reckoning"
        return "gps"

    def _spend(self, metres: float) -> None:
        self.flown_m += metres
        self.battery_pct = max(0.0, self.battery_pct - metres * self.drain_pct_per_m)

    def take_off(self, altitude_m: float = 10.0) -> None:
        self.airborne = True
        self.altitude_m = altitude_m
        self._spend(altitude_m / 5)

    def fly_to(self, x: float, y: float) -> None:
        self._spend(math.hypot(x - self.x, y - self.y))
        self.x, self.y = x, y

    def descend(self, metres: float) -> None:
        self.altitude_m -= metres
        self._spend(metres / 5)

    def climb(self, metres: float) -> None:
        self.altitude_m += metres
        self._spend(metres / 5)

    def land(self) -> None:
        self.altitude_m = 0.0
        self.airborne = False


class TelloDrone:
    """A real Tello, through the `djitellopy` library.

    NOT TESTED ON HARDWARE YET - written from the library's documented
    interface. Fly it indoors, in a clear room, with a hand near the laptop.

    A Tello has no GPS. It holds position with a downward camera, and it has
    no way to report where it is, so this adapter tracks position by adding
    up the moves it commanded. That is dead reckoning, and the adapter says
    so: `position_source` is "vision" while the drone's own positioning is
    healthy and "dead_reckoning" once you call `simulate_position_loss()`
    (cover the downward camera's view, or fly over a featureless floor, to
    see the real thing).

    Distances are scaled: 1 mission metre = `cm_per_m` centimetres of real
    movement, so a 30 m mission fits in a living room at the default 10.
    """

    def __init__(self, cm_per_m: int = 10):
        from djitellopy import Tello  # imported here so the simulator needs no extra install
        self._t = Tello()
        self._t.connect()
        self.cm_per_m = cm_per_m
        self.x = self.y = 0.0
        self._lost = False

    @property
    def battery_pct(self) -> float:
        return float(self._t.get_battery())

    @property
    def position(self) -> tuple[float, float]:
        return (round(self.x, 1), round(self.y, 1))

    @property
    def position_source(self) -> str:
        return "dead_reckoning" if self._lost else "vision"

    def simulate_position_loss(self) -> None:
        self._lost = True

    def take_off(self, altitude_m: float = 10.0) -> None:
        self._t.takeoff()

    def _move(self, positive, negative, metres: float) -> None:
        # The Tello accepts single moves of 20-500 cm, so long legs are split.
        cm = int(round(abs(metres) * self.cm_per_m))
        command = positive if metres >= 0 else negative
        while cm >= 20:
            step = min(cm, 500)
            command(step)
            cm -= step

    def fly_to(self, x: float, y: float) -> None:
        self._move(self._t.move_forward, self._t.move_back, y - self.y)
        self._move(self._t.move_right, self._t.move_left, x - self.x)
        self.x, self.y = x, y

    def descend(self, metres: float) -> None:
        self._move(self._t.move_down, self._t.move_up, metres)

    def climb(self, metres: float) -> None:
        self._move(self._t.move_up, self._t.move_down, metres)

    def land(self) -> None:
        self._t.land()
