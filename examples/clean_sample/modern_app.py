"""Clean control sample: uses only unaffected Python 3.13 standard library modules."""

import json
import sqlite3
from pathlib import Path
from urllib.parse import parse_qsl


def parse_query_to_json(query: str) -> str:
    pairs = dict(parse_qsl(query))
    return json.dumps(pairs, sort_keys=True)


def check_db_version() -> str:
    _ = Path(".")
    return sqlite3.sqlite_version
