from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field


@dataclass
class ToolPresence:
    tool_id:   str
    binary:    str
    installed: bool
    version:   str | None


@dataclass
class ToolSpec:
    binary:       str
    version_flag: list[str]
    python_tool:  bool = False   # retry with python3 on shebang/env failure


KNOWN_TOOLS: dict[str, ToolSpec] = {
    "amass":     ToolSpec("amass",     ["-version"]),
    "dnsx":      ToolSpec("dnsx",      ["-version"]),
    "rustscan":  ToolSpec("rustscan",  ["--version"]),
    "nmap_discovery": ToolSpec("nmap", ["--version"]),   # host_discovery uses the nmap binary
    # ProjectDiscovery httpx. The Python library's CLI is also called httpx but rejects -version.
    "httpx":     ToolSpec("httpx",     ["-version"]),
    "ffuf":      ToolSpec("ffuf",      ["-V"]),
    "nuclei":    ToolSpec("nuclei",    ["-version"]),
    "nikto":     ToolSpec("nikto",     ["-Version"]),
    "sqlmap":    ToolSpec("sqlmap",    ["--version"], python_tool=True),
    # These four adapters each self-check shutil.which(...) and raise if their binary is
    # missing (see e.g. DalfoxAdapter.execute), but that check is meaningless unless
    # PluginRegistry's own `installed` flag also reflects reality — without an entry here,
    # scan() never probes them, so ToolMetadata.installed stays at its default of True and
    # resolve() still hands the capability to an adapter whose binary isn't there.
    "naabu":     ToolSpec("naabu",     ["-version"]),
    "gobuster":  ToolSpec("gobuster",  ["version"]),
    "gau":       ToolSpec("gau",       ["--version"]),
    "katana":    ToolSpec("katana",    ["-version"]),
    "dalfox":    ToolSpec("dalfox",    ["--version"]),
    "nvd_cve":        ToolSpec("", []),   # HTTP-only, always available
    "form_crawler":   ToolSpec("", []),   # pure Python, always available
    "owasp_checker":  ToolSpec("", []),   # pure Python, always available
    "traffic_analyzer": ToolSpec("", []),  # pure Python, reads captures (HAR / Caido)
    "asset_analyzer": ToolSpec("", []),    # pure Python, stores/analyzes captured JS/CSS/HTML
}

_SHEBANG_ERRORS = ("no such file or directory", "exec format error", "bad interpreter")


class ToolDiscovery:
    def scan(self) -> dict[str, ToolPresence]:
        from redops.toolchain.installer import ensure_tool_path
        ensure_tool_path()   # tools put there by `redops tools install` are found here and by every adapter
        results: dict[str, ToolPresence] = {}
        for tool_id, spec in KNOWN_TOOLS.items():
            # Tools with no binary (e.g. HTTP-only adapters) are always available
            if not spec.binary:
                results[tool_id] = ToolPresence(tool_id, "", True, "http-only")
                continue
            path = shutil.which(spec.binary)
            if not path:
                results[tool_id] = ToolPresence(tool_id, spec.binary, False, None)
                continue
            presence = self._probe(tool_id, spec.binary, spec.version_flag)
            # If direct invocation failed due to a shebang/env issue and the tool
            # is known to be Python-based, retry via python3
            if not presence.installed and spec.python_tool:
                stderr = (presence.version or "").lower()
                if any(e in stderr for e in _SHEBANG_ERRORS):
                    presence = self._probe(tool_id, spec.binary, spec.version_flag,
                                          python3_wrapper=True)
            results[tool_id] = presence
        return results

    def _probe(
        self,
        tool_id: str,
        binary: str,
        version_flag: list[str],
        python3_wrapper: bool = False,
    ) -> ToolPresence:
        cmd = (["python3", shutil.which(binary)] if python3_wrapper else [binary]) + version_flag
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if out.returncode != 0:
                err = (out.stderr or out.stdout or "").strip()
                return ToolPresence(tool_id, binary, False, err[:80])
            raw = (out.stdout or out.stderr or "").strip()
            version = raw.splitlines()[0] if raw else "unknown"
            return ToolPresence(tool_id, binary, True, version)
        except Exception as exc:
            return ToolPresence(tool_id, binary, False, str(exc)[:80])

    def print_inventory(self, results: dict[str, ToolPresence]) -> None:
        for tool_id, presence in results.items():
            status = f"v {presence.version}" if presence.installed else "not found"
            print(f"[INFO]  {tool_id:<20} {'OK' if presence.installed else '--'}  {status}")
