"""Synthetic affected sample: legacy networking and CGI parsing."""

from cgi import parse_header
import importlib
import telnetlib
import xdrlib


def parse_content_type(header_value: str) -> tuple[str, dict[str, str]]:
    """Use removed cgi.parse_header alongside legacy protocol modules."""
    _ = (telnetlib, xdrlib)
    return parse_header(header_value)


def load_optional_plugin(module_name: str) -> object:
    """Dynamic import triggers a scanner warning instead of a silent miss."""
    return importlib.import_module(module_name)
