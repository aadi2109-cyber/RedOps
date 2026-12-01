from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Capability:
    id:                   str
    name:                 str
    phase:                str
    input_type:           str        # "domain"|"ip"|"cidr"|"url"|"host_list"|"port_map"
    output_type:          str        # "subdomain_list"|"port_map"|"path_list"|"finding_list"
    finding_types:        list[str]  # finding types this capability may legitimately produce
    requires:             list[str]  # capability IDs whose output must exist first
    enables:              list[str]  # capability IDs this unlocks
    target_types:         list[str]  # valid TargetType values
    opsec_min:            str        # SILENT|CAUTIOUS|NORMAL|AGGRESSIVE
    noise_level:          str        # LOW|MEDIUM|HIGH
    parallelisable:       bool       # can run concurrently with siblings
    idempotent:           bool       # safe to re-run
    estimated_duration_s: int
    # Port the capability's adapters connect to when a task names none. Policy
    # resolves it before authorization so an omitted port cannot bypass a
    # non-empty allowed_ports list. None = the capability has no single port
    # (port scans, DNS, passive lookups).
    default_port:         int | None = None
