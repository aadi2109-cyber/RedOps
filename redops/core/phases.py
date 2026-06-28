from __future__ import annotations

from enum import Enum


class KillChainPhase(str, Enum):
    RECON = "recon"
    SCANNING = "scanning"
    VULN_ANALYSIS = "vuln_analysis"
    EXPLOITATION = "exploitation"
    POST_EXPLOITATION = "post_exploitation"
    PERSISTENCE = "persistence"
    REPORTING = "reporting"
