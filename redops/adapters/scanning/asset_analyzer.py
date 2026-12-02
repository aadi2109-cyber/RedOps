from __future__ import annotations

import json
import sqlite3
import subprocess
from dataclasses import dataclass

from redops.adapters.base import ToolAdapter
from redops.adapters.scanning.traffic_analyzer import _target_host
from redops.core.asset_analysis import analyze_asset, classify, mask_secrets
from redops.core.asset_store import MAX_FILE_BYTES, AssetStore, clean_url
from redops.core.operator_input import NO_TRAFFIC_FOR_TARGET, NOT_CONFIGURED, SOURCE_ERROR, CaptureSilent
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.core.traffic_analysis import Exchange, host_in_target
from redops.core.traffic_sources import CaidoSource, TrafficSourceError, load_har
from redops.models.finding import Finding

# Masked asset text held between execute() and produce_findings() (where the
# engagement id is known and the store is written). Past this, assets are still
# analyzed but not kept, and the run says so.
MAX_PENDING_BYTES = 64 * 1024 * 1024

_SECRET_CATEGORY = "secret"


@dataclass
class _Pending:
    url: str
    kind: str
    content_type: str
    text: str
    endpoints: list[str]
    keys: list[str]  # finding keys this asset contributed to


class AssetAnalyzerAdapter(ToolAdapter):
    """
    Keeps the target's client-side files (JS, CSS, HTML, source maps) from traffic
    a proxy already captured, masked, in the engagement's asset store, and analyzes
    them for leaked secrets and client-side vulnerabilities. Sends nothing to the
    target. Same operator-configured sources as ``traffic_analyzer`` (``har_path``
    inside the capture directory, or Caido from the environment).

    A file already analyzed in this engagement (same URL, same content) is not
    reported again; a changed file is stored as a new version and re-reported.
    """

    name = "asset_analyzer"
    phase = "vuln_analysis"
    requires_network = False
    timeout_seconds = 300

    def __init__(self, store_factory=None) -> None:
        self._tool_version = "builtin-1.0"
        self._store_factory = store_factory or AssetStore.open_default
        self._results: list[dict] = []
        self._pending: list[_Pending] = []
        self._third_party: list[dict] = []

    def prepare(self) -> None:
        pass

    @staticmethod
    def _is_asset(ex: Exchange, host: str) -> bool:
        return (host_in_target(ex.host, host) and 200 <= ex.status < 300
                and classify(ex.url, ex.resp_header("content-type")) is not None)

    def _load(self, host: str, options: dict) -> tuple[list[Exchange], str]:
        """The target's asset exchanges. Raises ``CaptureSilent`` (the engine then asks the
        operator) when there is no capture or it holds no request for the target. A capture
        with traffic but no JS/CSS/HTML is not silent: the run just has nothing to keep."""
        har = options.get("har_path")
        if har:
            try:
                exchanges = load_har(har, body_limit=MAX_FILE_BYTES)
            except TrafficSourceError as exc:
                raise CaptureSilent(SOURCE_ERROR, f"could not read the HAR file: {exc}", source="har") from None
            if not any(host_in_target(e.host, host) for e in exchanges):
                raise CaptureSilent(
                    NO_TRAFFIC_FOR_TARGET,
                    f"the HAR file has {len(exchanges)} request(s), none for {host}", source="har")
            return [e for e in exchanges if self._is_asset(e, host)], "har"
        try:
            caido = CaidoSource.from_env()
        except TrafficSourceError as exc:
            raise CaptureSilent(SOURCE_ERROR, str(exc), source="caido") from None
        if caido is None:
            raise CaptureSilent(
                NOT_CONFIGURED,
                "no capture is configured: set REDOPS_CAIDO_URL and REDOPS_CAIDO_TOKEN for a "
                "running Caido, or import a HAR file from the capture directory")
        seen_target = False

        def keep(e: Exchange) -> bool:
            nonlocal seen_target
            seen_target = seen_target or host_in_target(e.host, host)
            return self._is_asset(e, host)

        try:
            kept = caido.fetch_assets(host, keep=keep, body_limit=MAX_FILE_BYTES)
        except TrafficSourceError as exc:
            raise CaptureSilent(SOURCE_ERROR, f"could not read from Caido: {exc}", source="caido") from None
        if not seen_target:
            # Does not poll: traffic_analyzer already waited out the silence window.
            raise CaptureSilent(NO_TRAFFIC_FOR_TARGET, f"Caido has no request for {host}", source="caido")
        return kept, "caido"

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        host = _target_host(target)
        self._results, self._pending, self._third_party = [], [], []
        exchanges, source = self._load(host, options)

        found: dict[str, dict] = {}
        seen: set[tuple[str, int]] = set()
        pending_bytes = dropped = 0
        for ex in exchanges:
            self.check_cancelled()
            url = clean_url(ex.url)
            text = ex.response_body
            if (url, hash(text)) in seen:
                continue
            seen.add((url, hash(text)))
            kind = classify(ex.url, ex.resp_header("content-type")) or "js"
            masked = mask_secrets(text)
            result = analyze_asset(url, kind, text, target_host=host,
                                   csp=ex.resp_header("content-security-policy"), masked=masked)
            keys = []
            for f in result.findings:
                # The same secret in several files is one finding; everything else is per file.
                key = json.dumps([f["check"], f.get("fingerprint")] if f["category"] == _SECRET_CATEGORY
                                 else [f["check"], url, f.get("line"), f.get("sink"), f.get("key")])
                keys.append(key)
                if key in found:
                    found[key]["occurrences"] += 1
                    found[key]["also_in"] = (found[key].get("also_in", []) + [url])[:5]
                else:
                    f["occurrences"] = 1
                    f["capture_source"] = source
                    found[key] = f
            self._third_party.extend(result.third_party)
            if pending_bytes + len(text) > MAX_PENDING_BYTES:
                dropped += 1
                continue
            pending_bytes += len(text)
            self._pending.append(_Pending(url, kind, ex.resp_header("content-type"), text,
                                          result.endpoints, keys))
        self._results = [{**f, "_key": k} for k, f in found.items()]
        self.report.record_ok()
        if not exchanges:
            self.report.warn(f"asset_analyzer: traffic for {host} has no JS, CSS or HTML responses")
        if dropped:
            self.report.warn(f"asset_analyzer: {dropped} asset(s) analyzed but not stored "
                             f"(more than {MAX_PENDING_BYTES // (1024 * 1024)} MB in one run)")
        return subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

    def _store(self, engagement_id: str) -> set[str]:
        """Write pending assets. Returns the finding keys that only came from files
        this engagement had already analyzed (so they are not reported again)."""
        if not self._pending and not self._third_party:
            return set()
        try:
            store = self._store_factory()
        except (OSError, sqlite3.Error) as exc:
            self.report.warn(f"asset_analyzer: asset store unavailable ({type(exc).__name__}); "
                             "findings reported, files not kept")
            return set()
        fresh: set[str] = set()
        stale: set[str] = set()
        not_stored = 0
        try:
            for p in self._pending:
                try:
                    rec = store.put(engagement_id, p.url, p.kind, p.text,
                                    content_type=p.content_type, endpoints=p.endpoints)
                except (OSError, sqlite3.Error) as exc:
                    self.report.warn(f"asset_analyzer: could not store {p.url} ({type(exc).__name__})")
                    fresh.update(p.keys)
                    continue
                if rec.status == "not_stored":
                    not_stored += 1
                (stale if rec.status == "unchanged" else fresh).update(p.keys)
            for t in self._third_party:
                try:
                    store.add_third_party(engagement_id, t["url"], t["kind"], t["has_integrity"])
                except (OSError, sqlite3.Error):
                    continue
        finally:
            store.close()
        if not_stored:
            self.report.warn(f"asset_analyzer: engagement asset cap reached; {not_stored} file(s) "
                             "indexed but not stored")
        return stale - fresh

    def capture_stdout(self, proc: subprocess.CompletedProcess) -> str:
        return json.dumps(self._results)

    def capture_stderr(self, proc: subprocess.CompletedProcess) -> str:
        return ""

    def parse(self, raw: str) -> list[dict]:
        try:
            return json.loads(raw) if raw.strip() else []
        except json.JSONDecodeError:
            return []

    def normalize(self, parsed: list[dict]) -> list[dict]:
        return [{**item,
                 "type": "exposed_secret" if item["category"] == _SECRET_CATEGORY else "client_side_vulnerability",
                 "value": item["url"], "confidence": item.get("confidence", "MEDIUM")}
                for item in parsed]

    def produce_findings(self, normalized: list[dict], engagement_id: str) -> list[Finding]:
        already = self._store(engagement_id)
        out = []
        for item in normalized:
            if item.pop("_key", None) in already:
                continue
            out.append(Finding(
                engagement_id=engagement_id,
                phase=self.phase,
                title=f"[client] {item['check'].replace('_', ' ').capitalize()} — {item['url']}",
                severity=item["severity"],
                description=item["description"],
                evidence=item,
                type=item["type"],
                target=item["url"],
                cvss_score=item["cvss_score"],
                producing_tool=self.name,
                tool_version=self._tool_version,
                producing_module="vuln_analysis",
                raw_output_hash=self.hash_output(json.dumps(item, sort_keys=True)),
            ))
        self._pending, self._third_party = [], []
        return out

    def cleanup(self) -> None:
        self._results, self._pending, self._third_party = [], [], []


PluginRegistry.get_instance().register(
    "client_asset_analysis",
    AssetAnalyzerAdapter,
    ToolMetadata(
        tool_id="asset_analyzer",
        binary_name="",
        binary_version="",
        capabilities=["client_asset_analysis"],
        supported_phases=["vuln_analysis"],
        input_types=["capture"],
        output_schema="vulnerability_list",
        requirements=[],
        estimated_runtime_s=60,
        risk_level="LOW",
        required_privileges="none",
    ),
)
