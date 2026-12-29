"""Dynamic import case: must emit a warning rather than crash or fabricate a static hit."""

import importlib

MOD = importlib.import_module("imghdr")
