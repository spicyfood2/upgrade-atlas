"""Clean relative import and unaffected stdlib imports."""

import json
from pathlib import Path
from . import cgi


def serialize_status(root: Path) -> str:
    return json.dumps({"root": root.name, "helper": cgi.local_helper()})
