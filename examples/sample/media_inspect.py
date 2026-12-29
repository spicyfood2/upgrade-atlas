"""Synthetic affected sample: legacy media inspection utilities."""

import imghdr as img
import sndhdr, aifc


def detect_media(path: str) -> str | None:
    """Example function referencing removed media-inspection stdlib modules."""
    _ = (sndhdr, aifc)
    return img.what(path)
