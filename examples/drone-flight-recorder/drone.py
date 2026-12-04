"""The two drones the mission script can fly.

Both expose the same small interface, so mission.py does not know or care
which one it has:

    take_off()  fly_to(x, y)  descend(metres)  climb(metres)  land()
    battery_pct  altitude_m  x  y  position  position_source
    on_sample    set this to a function to receive telemetry readings

SimDrone is a deterministic simulator: no hardware, no randomness, the same
flight every run. TelloDrone drives a real Ryze/DJI Tello over Wi-Fi.
"""

from __future__ import annotations

import math
import time


class SimDrone:
    """A flat-world simulated drone. Distances are metres, home is (0, 0).

    It moves in half-second steps and reports a telemetry reading after each
    one to `on_sample`, the way a real aircraft streams its state.

    The scenario is scripted so the interesting things always happen:
      - the primary position source drops out after `gps_fails_after_m`
        metres flown;
      - a gust on the leg to `gust_on_leg_to` leaves the drone short of where
        it was told to go;
      - the battery drains fast enough that the last leg of the default
        mission is not affordable.
    """

    STEP_S = 0.5
    SPEED_M_S = 4.0
    CLIMB_M_S = 2.0

    def __init__(self, battery_pct: float = 100.0, drain_pct_per_m: float = 0.9,
                 gps_fails_after_m: float | None = 35.0,
                 gust_on_leg_to: tuple[float, float] | None = (14, -8),
                 gust_offset_m: tuple[float, float] = (1.2, -1.1)):
        self.x = self.y = 0.0
        self.altitude_m = 0.0
        self.battery_pct = battery_pct
        self.drain_pct_per_m = drain_pct_per_m
        self.gps_fails_after_m = gps_fails_after_m
        self.gust_on_leg_to = gust_on_leg_to
        self.gust_offset_m = gust_offset_m
        self.flown_m = 0.0
        self.clock_s = 0.0
        self.airborne = False
        self.on_sample = None   # set by the caller to receive telemetry

    @property
    def position(self) -> tuple[float, float]:
        return (round(self.x, 1), round(self.y, 1))

    @property
    def position_source(self) -> str:
        """What the drone is navigating by right now."""
        if self.gps_fails_after_m is not None and self.flown_m >= self.gps_fails_after_m:
            return "dead_reckoning"
        return "gps"

    def _tick(self, dx: float = 0.0, dy: float = 0.0, dalt: float = 0.0) -> None:
        """Advance one step and report where the drone now is."""
        self.x += dx
        self.y += dy
        self.altitude_m += dalt
        horizontal = math.hypot(dx, dy)
        self.flown_m += horizontal
        spent = horizontal * self.drain_pct_per_m + abs(dalt) * self.drain_pct_per_m / 5
        self.battery_pct = max(0.0, self.battery_pct - spent)
        self.clock_s += self.STEP_S
        if self.on_sample:
            self.on_sample({"t": round(self.clock_s, 1), "x": round(self.x, 2),
                            "y": round(self.y, 2), "alt_m": round(self.altitude_m, 2),
                            "battery_pct": round(self.battery_pct, 1),
                            "source": self.position_source})

    def _move(self, dx: float, dy: float, dalt: float, per_step: float) -> None:
        distance = max(math.hypot(dx, dy), abs(dalt))
        steps = max(1, math.ceil(distance / per_step))
        for _ in range(steps):
            self._tick(dx / steps, dy / steps, dalt / steps)

    def take_off(self, altitude_m: float = 10.0) -> None:
        self.airborne = True
        self._move(0, 0, altitude_m, self.CLIMB_M_S * self.STEP_S)

    def fly_to(self, x: float, y: float) -> None:
        if self.gust_on_leg_to == (x, y):
            # The gust is spent on this leg; a second attempt gets there.
            self.gust_on_leg_to = None
            x, y = x + self.gust_offset_m[0], y + self.gust_offset_m[1]
        self._move(x - self.x, y - self.y, 0, self.SPEED_M_S * self.STEP_S)

    def descend(self, metres: float) -> None:
        self._move(0, 0, -metres, self.CLIMB_M_S * self.STEP_S)

    def climb(self, metres: float) -> None:
        self._move(0, 0, metres, self.CLIMB_M_S * self.STEP_S)

    def land(self) -> None:
        self._move(0, 0, -self.altitude_m, self.CLIMB_M_S * self.STEP_S)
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
        self._t0 = time.monotonic()
        self.on_sample = None   # set by the caller to receive telemetry

    @property
    def battery_pct(self) -> float:
        return float(self._t.get_battery())

    @property
    def altitude_m(self) -> float:
        """Height above the floor, in mission metres (see cm_per_m)."""
        return self._t.get_height() / self.cm_per_m

    def _report(self) -> None:
        # One reading per completed move. x and y are what was commanded, not
        # measured: the Tello cannot report its own horizontal position.
        if self.on_sample:
            self.on_sample({"t": round(time.monotonic() - self._t0, 1), "x": self.x, "y": self.y,
                            "alt_m": round(self.altitude_m, 2), "battery_pct": self.battery_pct,
                            "source": self.position_source})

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
        self._report()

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
        self._report()

    def descend(self, metres: float) -> None:
        self._move(self._t.move_down, self._t.move_up, metres)
        self._report()

    def climb(self, metres: float) -> None:
        self._move(self._t.move_up, self._t.move_down, metres)
        self._report()

    def land(self) -> None:
        self._t.land()
        self._report()
