from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import time
from urllib.parse import urlsplit

from redops.adapters.base import ToolAdapter
from redops.core.endpoint_model import (
    EndpointModel, IdentityError, IdentityMap, TrafficStateStore, exchange_id, identity_file_path,
    load_identities,
)
from redops.core.operator_input import (
    NO_NEW_TRAFFIC, NO_TRAFFIC_FOR_TARGET, NOT_CONFIGURED, SOURCE_ERROR, CaptureSilent,
)
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.core.traffic_analysis import Exchange, analyze_keyed, host_in_target, merge_finding
from redops.core.traffic_checks_access import exchange_checks, model_checks, strict_cookie_names
from redops.core.traffic_sources import CaidoSource, TrafficSourceError, load_har
from redops.models.finding import Finding

# Engagement id used for the traffic state when the adapter runs outside an engagement.
_ADHOC = "_adhoc"


def _target_host(target: str) -> str:
    host = urlsplit(target).hostname if "://" in target else target.split("/")[0].split(":")[0]
    return (host or "").lower()


def _has_target_traffic(exchanges, host: str) -> bool:
    return any(host_in_target(ex.host, host) for ex in exchanges)


def finding_key(key: tuple) -> str:
    """Stable, value-free id of a finding's deduplication key (keys may hold a masked
    secret's raw match, so only the hash is stored)."""
    return hashlib.sha256(json.dumps(list(key), default=str).encode()).hexdigest()[:40]


class TrafficAnalyzerAdapter(ToolAdapter):
    """
    Passive, continuous analysis of HTTP traffic captured by a proxy (Caido via
    ``caido-cli``, or any HAR export). Sends nothing to the target. Only exchanges for
    the task's target host and its subdomains are analyzed. The capture source and the
    identities file are operator-configured (environment / ``har_path`` inside the
    capture directory), never chosen by the LLM.

    Each run reads only requests it has not analyzed before (Caido cursor plus the ids
    already seen, both saved per engagement), folds them into the engagement's endpoint
    model and runs two kinds of check: per-request ones (headers, cookies, secrets,
    SSRF-shaped parameters, JWTs, CSRF, ...) and cross-request ones over the model
    (IDOR, broken access control). With Caido it keeps polling while traffic arrives,
    up to the watch window, and stops once the capture has been silent for the silence
    threshold. A finding already reported in this engagement is not reported again.

    When there is nothing new to analyze it raises ``CaptureSilent`` and the engine
    asks the operator: wait, import a HAR file, skip, or abort.
    """

    name = "traffic_analyzer"
    phase = "vuln_analysis"
    requires_network = False
    timeout_seconds = 120

    def __init__(self, silence_threshold_s: float | None = None,
                 poll_interval_s: float | None = None, watch_s: float | None = None,
                 state_factory=None) -> None:
        self._tool_version = "builtin-2.0"
        self._results: list[dict] = []
        if silence_threshold_s is None or poll_interval_s is None or watch_s is None:
            from redops.config import get_settings
            settings = get_settings()
            if silence_threshold_s is None:
                silence_threshold_s = settings.capture_silence_threshold_s
            if poll_interval_s is None:
                poll_interval_s = settings.capture_poll_interval_s
            if watch_s is None:
                watch_s = settings.capture_watch_s
        self.silence_threshold_s = max(0.0, float(silence_threshold_s))
        self.poll_interval_s = max(0.1, float(poll_interval_s))
        self.watch_s = max(0.0, float(watch_s))
        # The adapter may wait for the whole silence window, then keep watching for up to
        # the watch window, so its time budget covers both plus the analysis itself.
        self.timeout_seconds = int(self.silence_threshold_s + self.watch_s) + 120
        self._state_factory = state_factory or TrafficStateStore.open_default
        self._state: TrafficStateStore | None = None
        self._eid = _ADHOC
        self._model: EndpointModel | None = None
        self._seen: list[str] = []
        self._cursor: str | None = None
        self._found: dict[tuple, dict] = {}
        self.summary: dict = {}

    def prepare(self) -> None:
        pass

    # ── state ────────────────────────────────────────────────────────────────

    def _open_state(self) -> TrafficStateStore:
        if self.engagement_id:
            try:
                return self._state_factory()
            except (OSError, sqlite3.Error) as exc:
                self.report.warn(f"traffic_analyzer: traffic state store unavailable ({type(exc).__name__}); "
                                 "this run is analyzed on its own and may repeat earlier findings")
        return TrafficStateStore.in_memory()

    def _identities(self, salt: bytes) -> IdentityMap:
        try:
            return load_identities(salt, identity_file_path())
        except IdentityError as exc:
            # Degrade to unlabelled identities rather than stop the analysis.
            self.report.warn(f"traffic_analyzer: identities file ignored: {exc}")
            return IdentityMap(salt)

    # ── run ──────────────────────────────────────────────────────────────────

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        """Read new traffic and analyze it. Raises ``CaptureSilent`` (the engine then asks
        the operator) when no capture is configured, the capture cannot be read, or it has
        no request for the target that was not already analyzed. Never records a quiet
        failure for those cases."""
        host = _target_host(target)
        self._results, self._found, self._seen, self._cursor = [], {}, [], None
        self._eid = self.engagement_id or _ADHOC
        if self._state is None:
            self._state = self._open_state()
        identities = self._identities(self._state.salt(self._eid))
        self._model = self._state.load_model(self._eid, identities)
        self.summary = {"new_exchanges": 0, "endpoints": 0,
                        "labelled_identities": len(identities.labelled)}
        har = options.get("har_path")
        if har:
            source = "har"
            try:
                exchanges = load_har(har)
            except TrafficSourceError as exc:
                raise CaptureSilent(SOURCE_ERROR, f"could not read the HAR file: {exc}", source=source) from None
            if not _has_target_traffic(exchanges, host):
                raise CaptureSilent(
                    NO_TRAFFIC_FOR_TARGET,
                    f"the HAR file has {len(exchanges)} request(s), none for {host}", source=source)
            if not self._ingest(self._take_new(exchanges, host), host):
                raise CaptureSilent(
                    NO_NEW_TRAFFIC,
                    f"every request for {host} in the HAR file was already analyzed in this engagement",
                    source=source)
        else:
            source = "caido"
            try:
                caido = CaidoSource.from_env()
            except TrafficSourceError as exc:
                raise CaptureSilent(SOURCE_ERROR, str(exc), source=source) from None
            if caido is None:
                raise CaptureSilent(
                    NOT_CONFIGURED,
                    "no capture is configured: set REDOPS_CAIDO_URL and REDOPS_CAIDO_TOKEN for a "
                    "running Caido, or import a HAR file from the capture directory")
            self._watch_caido(caido, host)
        self.check_cancelled()
        for key, finding in model_checks(self._model, host):
            merge_finding(self._found, key, finding)
        self.summary["endpoints"] = len(self._model.endpoints)
        self._results = [{**f, "capture_source": source, "_key": finding_key(k)}
                         for k, f in self._found.items()]
        self.report.record_ok()
        return subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

    def _take_new(self, exchanges: list[Exchange], host: str) -> list[tuple[str, Exchange]]:
        """Target exchanges not analyzed before (in this engagement or this run)."""
        target = [e for e in exchanges if host_in_target(e.host, host)]
        ids = [exchange_id(e) for e in target]
        assert self._state is not None
        done = self._state.seen(self._eid, ids) | set(self._seen)
        out: list[tuple[str, Exchange]] = []
        for i, e in zip(ids, target):
            if i not in done:
                done.add(i)
                out.append((i, e))
        return out

    def _ingest(self, new: list[tuple[str, Exchange]], host: str) -> int:
        """Analyze new exchanges and fold them into the endpoint model."""
        if not new:
            return 0
        assert self._model is not None
        exchanges = [e for _, e in new]
        found, _ = analyze_keyed(exchanges, host)
        for key, finding in found.items():
            if key in self._found:
                self._found[key]["occurrences"] += finding["occurrences"]
            else:
                self._found[key] = finding
        strict = strict_cookie_names(exchanges)
        for _, ex in new:
            self.check_cancelled()
            auth = self._model.identities.resolve(ex)
            self._model.observe(ex, auth)
            for key, finding in exchange_checks(ex, auth, host, strict):
                merge_finding(self._found, key, finding)
        self._seen.extend(i for i, _ in new)
        self.summary["new_exchanges"] = self.summary.get("new_exchanges", 0) + len(new)
        return len(new)

    def _watch_caido(self, caido: CaidoSource, host: str) -> None:
        """Poll Caido (on loopback, never the target) from the saved cursor. Before any new
        request arrives, give up after the silence threshold (the operator is asked). Once
        traffic flows, keep analyzing until it has been silent for the threshold or the
        watch window ends."""
        assert self._state is not None
        cursor = self._state.cursor(self._eid) or None
        had_history = bool(cursor) or self._state.seen_count(self._eid) > 0
        saw_target = False
        retried = False
        started = last_new = time.monotonic()
        while True:
            self.check_cancelled()
            try:
                exchanges, cursor = caido.fetch_since(host, cursor)
            except TrafficSourceError as exc:
                if cursor and not retried:
                    # A saved cursor Caido no longer accepts (instance reset, project switch):
                    # read from the start once; the seen ids keep it from double-reporting.
                    self.report.warn("traffic_analyzer: Caido rejected the saved cursor; re-reading "
                                     "the capture from the start")
                    cursor, retried = None, True
                    continue
                raise CaptureSilent(SOURCE_ERROR, f"could not read from Caido: {exc}", source="caido") from None
            self._cursor = cursor or ""
            saw_target = saw_target or _has_target_traffic(exchanges, host)
            now = time.monotonic()
            if self._ingest(self._take_new(exchanges, host), host):
                last_new = now
            silent_for = now - last_new
            if self._seen:
                if silent_for >= self.silence_threshold_s or now - started >= self.watch_s:
                    return
                remaining = self.silence_threshold_s - silent_for
            else:
                remaining = self.silence_threshold_s - silent_for
                if remaining <= 0:
                    if had_history or saw_target:
                        raise CaptureSilent(
                            NO_NEW_TRAFFIC,
                            f"Caido has no new request for {host} for {self.silence_threshold_s:.0f}s "
                            "(keep browsing the target through the Caido proxy, or import a HAR file)",
                            silence_s=silent_for, source="caido")
                    raise CaptureSilent(
                        NO_TRAFFIC_FOR_TARGET,
                        f"Caido has no request for {host} after {self.silence_threshold_s:.0f}s "
                        "(browse the target through the Caido proxy, or import a HAR file)",
                        silence_s=silent_for, source="caido")
            self._sleep(max(0.0, min(self.poll_interval_s, remaining)))

    def _sleep(self, seconds: float) -> None:
        if self.cancel_token is not None:
            self.cancel_token.wait(seconds)
            self.cancel_token.raise_if_stopped()
        else:
            time.sleep(seconds)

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
        return [{**item, "type": item.get("finding_type", "web_vulnerability"), "value": item["url"],
                 "confidence": item.get("confidence", "MEDIUM")}
                for item in parsed]

    def produce_findings(self, normalized: list[dict], engagement_id: str) -> list[Finding]:
        """Findings not already reported in this engagement. Saves the run (endpoint
        model, analyzed exchange ids, cursor, reported finding keys) in one transaction."""
        keys = [str(item.get("_key", "")) for item in normalized]
        state = self._state
        already: set[str] = set()
        if state is not None:
            already = state.reported(self._eid, [k for k in keys if k])
        out: list[Finding] = []
        reported: list[str] = []
        for key, item in zip(keys, normalized):
            item.pop("_key", None)
            if key and key in already:
                continue
            reported.append(key)
            prefix = f"[{item['owasp']}]" + (" candidate:" if item.get("needs_confirmation") else "")
            out.append(Finding(
                engagement_id=engagement_id,
                phase=self.phase,
                title=f"{prefix} {item['check'].replace('_', ' ').title()} — {item['url']}",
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
        if state is not None:
            try:
                state.commit(self._eid, model=self._model, seen=self._seen, cursor=self._cursor,
                             reported=[k for k in reported if k])
            except sqlite3.Error as exc:
                self.report.warn(f"traffic_analyzer: could not save the traffic state "
                                 f"({type(exc).__name__}); the next run may repeat this one")
        if self.summary:
            self.report.warn(
                f"traffic_analyzer: {self.summary.get('new_exchanges', 0)} new request(s), "
                f"{self.summary.get('endpoints', 0)} endpoint(s) in the model, "
                f"{self.summary.get('labelled_identities', 0)} named identities, "
                f"{len(normalized) - len(out)} finding(s) already reported")
        return out

    def cleanup(self) -> None:
        self._results, self._found, self._seen = [], {}, []
        self._model = None
        if self._state is not None:
            self._state.close()
            self._state = None


PluginRegistry.get_instance().register(
    "http_traffic_analysis",
    TrafficAnalyzerAdapter,
    ToolMetadata(
        tool_id="traffic_analyzer",
        binary_name="",
        binary_version="",
        capabilities=["http_traffic_analysis"],
        supported_phases=["vuln_analysis"],
        input_types=["capture"],
        output_schema="vulnerability_list",
        requirements=[],
        estimated_runtime_s=30,
        risk_level="LOW",
        required_privileges="none",
    ),
)
