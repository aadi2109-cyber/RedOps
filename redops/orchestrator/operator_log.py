"""
operator_log.py — backward-compat shim.
All logic lives in redops.kernel.ledger (Ledger).
Importing OperatorLog from here still works unchanged.
"""
from redops.kernel.ledger import Ledger as OperatorLog  # noqa: F401

__all__ = ["OperatorLog"]
