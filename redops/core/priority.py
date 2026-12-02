"""Finding priority: how urgently a finding should be investigated.

priority = severity x confidence x exposure x exploitability

Pure functions over finding fields, so nothing new is stored and no DB
migration is needed. Info-severity findings score 0 and never trigger an
investigation on their own; they can still feed chains as `enables` inputs.
"""
from __future__ import annotations

SEVERITY_WEIGHT = {"critical": 1.0, "high": 0.8, "medium": 0.5, "low": 0.2, "info": 0.0}

# Exploitability by finding type. Unknown types get a neutral middle value.
EXPLOITABILITY = {
    "vulnerability": 0.8,
    "credential": 0.9,
    "exposed_secret": 0.9,
    # Passive candidates from traffic analysis (not confirmed by a request of ours).
    "idor_candidate": 0.7,
    "access_control_issue": 0.7,
    "ssrf_candidate": 0.6,
    "web_form": 0.6,
    "web_param": 0.6,
    "web_path": 0.3,
    "open_port": 0.2,
}
_DEFAULT_EXPLOITABILITY = 0.5


def exposure(evidence: dict) -> float:
    """1.0 when reachable without auth; lower when the finding needs a session."""
    return 0.5 if (evidence or {}).get("auth_required") else 1.0


def priority(severity: str, confidence: float, finding_type: str, evidence: dict | None = None) -> float:
    sev = SEVERITY_WEIGHT.get(str(severity or "info").lower(), 0.0)
    conf = min(max(float(confidence or 0.0), 0.0), 1.0)
    expl = EXPLOITABILITY.get(finding_type, _DEFAULT_EXPLOITABILITY)
    return round(sev * conf * exposure(evidence or {}) * expl, 4)
