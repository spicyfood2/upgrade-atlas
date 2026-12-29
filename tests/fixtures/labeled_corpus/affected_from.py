"""Labeled positive cases: absolute from-imports and plain import."""

from cgi import parse_header
from aifc import Error as AifcError
import xdrlib

_ = (parse_header, AifcError, xdrlib)
