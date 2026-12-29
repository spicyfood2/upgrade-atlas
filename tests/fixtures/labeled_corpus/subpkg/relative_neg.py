"""Relative import inside subpackage must not be flagged."""

from . import imghdr

_ = imghdr
