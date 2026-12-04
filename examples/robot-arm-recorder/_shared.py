"""Borrow the recording layer from the drone example, unchanged.

The point of this example is that flightlog.py needs no edits to record a
different kind of machine, so it is imported from where it already lives
rather than copied.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "drone-flight-recorder"))
