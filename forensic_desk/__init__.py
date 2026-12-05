"""Minimal chain-of-custody and provenance review desk simulation."""

from .course import CourseDesk
from .intake import IntakeDesk, make_tree_writable
from .review import ReviewDesk
from .station import verify_station_bundle

__all__ = [
    "IntakeDesk",
    "ReviewDesk",
    "CourseDesk",
    "verify_station_bundle",
    "make_tree_writable",
]
__version__ = "1.0.0"
