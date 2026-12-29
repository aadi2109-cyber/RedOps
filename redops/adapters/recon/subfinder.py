"""subfinder is a declarative tool: its definition is redops/tools/subfinder.yaml.

This module keeps the old import path working. Importing it makes sure the manifests are
loaded and exposes the generated adapter class as ``SubfinderAdapter``.
"""
from __future__ import annotations

from redops.tools.loader import builtin_adapter_class, load_all

load_all()
SubfinderAdapter = builtin_adapter_class("subfinder")

__all__ = ["SubfinderAdapter"]
