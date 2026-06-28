"""Scanning adapters."""

from .ffuf import FfufAdapter
from .nmap import NmapAdapter

__all__ = ["FfufAdapter", "NmapAdapter"]

