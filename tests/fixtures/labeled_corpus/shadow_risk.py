"""Instructive false-positive risk: imports local `pipes.py` rather than stdlib `pipes`."""

import pipes

RESULT = pipes.run_pipe()
