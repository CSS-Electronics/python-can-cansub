"""
python-can interface for the CSS Electronics CANsub CAN bus interfaces (``interface="cansub"``),
including a webCAN-compatible CSV reader/writer that replaces the python-can default for ``.csv`` files,
and a timestamp preserving python-can interface for SocketCAN virtual interfaces (``interface="socketcan_vcan"``, Linux).

Full documentation with usage examples: ``README.md`` in this package directory
(``importlib.resources.files("python_can_cansub") / "README.md"``).
"""

import sys

from can.io.logger import MESSAGE_WRITERS
from can.io.player import MESSAGE_READERS

from .cansub_protocol import CanSubErrorFrameType
from .cansub import CANSUB_ROOT_CERT, CanSub, CanSubHwFilter
from .cansub_csv import CanSubCSVWriter, CanSubCSVReader

if sys.platform == "linux":
    from .socketcan_vcan import SocketcanVcanBus

# Override the default python-can CSV writer/reader with the webCAN-compatible ones.
# NOTE: The forced assignment is required: the python-can entry-point plugin loading skips
# suffixes that already have a builtin handler (".csv" has), so the entry points declared in
# pyproject.toml cannot override it themselves. They still matter - loading them makes
# python-can import this package (running this override) even when the user never does.
MESSAGE_WRITERS[".csv"] = CanSubCSVWriter
MESSAGE_READERS[".csv"] = CanSubCSVReader