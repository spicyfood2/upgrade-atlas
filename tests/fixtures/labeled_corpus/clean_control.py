"""Labeled clean negative case: unaffected stdlib and string mention only."""

import json
from pathlib import Path

DOC_NOTE = "import imghdr should not trigger when inside a string literal"
_ = (json, Path, DOC_NOTE)
