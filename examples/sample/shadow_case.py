"""Synthetic sample demonstrating local shadowing of a removed stdlib name."""

import pipes


def format_item(name: str) -> str:
    return pipes.quote_label(name)
