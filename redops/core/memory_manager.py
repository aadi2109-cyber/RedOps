"""
memory_manager.py — backward-compat shim.
All logic lives in redops.kernel.facts (FactStore).
Importing MemoryManager from here still works unchanged.
"""
from redops.kernel.facts import (  # noqa: F401
    FactStore as MemoryManager,
    _DictNamespace,
    Observation,
    MemorySnapshot,
    PlanningContext,
)

__all__ = ["MemoryManager", "Observation", "MemorySnapshot", "PlanningContext"]
