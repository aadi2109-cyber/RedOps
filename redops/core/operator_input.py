"""
operator_input.py — questions the engine asks the operator mid-run, and their answers.

Gates (``core/policy.py``) answer one question: may this phase run? Some work needs a
different answer from the operator, for example "the proxy capture has nothing for this
target: wait, import a HAR file, skip the analyzer, or abort?". That is what this module
is for. It mirrors ``GateKeeper``:

* An adapter raises ``OperatorInputRequired`` (here: ``CaptureSilent``) instead of
  recording a quiet failure.
* ``ExecutionEngine`` catches it and calls ``OperatorInputBroker.ask``, which keeps the
  pending question, writes it to the audit ledger and publishes ``CAPTURE_SILENT``.
* The front end (CLI prompt, TUI bridge) shows the question and calls ``answer``. The
  answer is validated against the question's options, written to the ledger and published
  as ``OPERATOR_ANSWERED``.
* The engine waits for the answer for that one task only, then acts on it.

The broker never answers on its own. The only answer it makes is ``abort`` when the
engagement itself is aborted (``OPERATOR_ABORTED``), so a cancelled run never stays
blocked on a question nobody will answer.
"""
from __future__ import annotations

import asyncio
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable
from uuid import uuid4

# ── what can be asked ────────────────────────────────────────────────────────

WAIT = "wait"
IMPORT_HAR = "import_har"
SKIP = "skip"
ABORT = "abort"

CAPTURE_OPTIONS: tuple[str, ...] = (WAIT, IMPORT_HAR, SKIP, ABORT)

OPTION_LABELS: dict[str, str] = {
    WAIT: "wait and poll the capture again",
    IMPORT_HAR: "import a HAR file from the capture directory",
    SKIP: "skip the traffic analyzer for this run",
    ABORT: "abort the engagement",
}

# Why a capture is silent. ``no_new_traffic`` is raised by continuous polling, which
# reads only requests newer than its saved cursor.
NOT_CONFIGURED = "not_configured"
NO_TRAFFIC_FOR_TARGET = "no_traffic_for_target"
NO_NEW_TRAFFIC = "no_new_traffic"
SOURCE_ERROR = "source_error"
SILENT_REASONS: tuple[str, ...] = (NOT_CONFIGURED, NO_TRAFFIC_FOR_TARGET, NO_NEW_TRAFFIC, SOURCE_ERROR)

KIND_CAPTURE_SILENT = "capture_silent"


class OperatorInputRequired(Exception):
    """Raised by an adapter when it cannot go on without the operator's answer.
    The message (``detail``) is shown to the operator, so it must not hold secrets."""

    kind = "operator_input"

    def __init__(self, reason: str, detail: str, options: tuple[str, ...]) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail
        self.options = tuple(options)


class CaptureSilent(OperatorInputRequired):
    """The capture has nothing to analyze for the target (or there is no capture)."""

    kind = KIND_CAPTURE_SILENT

    def __init__(self, reason: str, detail: str, *, silence_s: float = 0.0, source: str = "") -> None:
        if reason not in SILENT_REASONS:
            raise ValueError(f"unknown capture silence reason {reason!r}")
        super().__init__(reason, detail, CAPTURE_OPTIONS)
        self.silence_s = silence_s
        self.source = source


# ── question / answer records ────────────────────────────────────────────────

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class OperatorAnswer:
    question_id: str
    choice: str
    value: str = ""          # import_har: the resolved path inside the capture directory
    actor: str = "operator"
    at: str = field(default_factory=_now)
    automatic: bool = False  # True only for the abort made when the engagement was aborted

    def to_dict(self) -> dict:
        return {"question_id": self.question_id, "choice": self.choice, "value": self.value,
                "actor": self.actor, "at": self.at, "automatic": self.automatic}


@dataclass
class OperatorQuestion:
    id: str
    engagement_id: str
    kind: str
    reason: str
    detail: str
    options: tuple[str, ...]
    task_id: str = ""
    capability: str = ""
    target: str = ""
    source: str = ""
    silence_s: float = 0.0
    asked_at: str = field(default_factory=_now)
    answer: OperatorAnswer | None = None

    def to_dict(self) -> dict:
        return {"question_id": self.id, "engagement_id": self.engagement_id, "kind": self.kind,
                "reason": self.reason, "detail": self.detail, "options": list(self.options),
                "option_labels": {o: OPTION_LABELS.get(o, o) for o in self.options},
                "task_id": self.task_id, "capability": self.capability, "target": self.target,
                "source": self.source, "silence_s": self.silence_s, "asked_at": self.asked_at}


class InvalidAnswer(ValueError):
    """The answer does not fit the question. The message is safe to show the operator."""


# ── broker ───────────────────────────────────────────────────────────────────

class OperatorInputBroker:
    """Holds pending questions and their answers. Safe to call from any thread: the engine
    waits on the event loop, the CLI answers inside ``publish`` and the TUI answers from
    its request thread."""

    def __init__(self, event_bus=None, audit=None,
                 har_resolver: Callable[[str], str] | None = None) -> None:
        self._bus = event_bus
        self._audit = audit
        self._har_resolver = har_resolver or _resolve_har
        self._questions: dict[str, OperatorQuestion] = {}
        self._events: dict[str, threading.Event] = {}
        self._lock = threading.Lock()
        if event_bus is not None:
            from redops.core.events import OPERATOR_ABORTED
            event_bus.subscribe(OPERATOR_ABORTED, self.on_engagement_aborted)

    # asking ---------------------------------------------------------------
    def ask(self, engagement_id: str, request: OperatorInputRequired, *, task_id: str = "",
            capability: str = "", target: str = "") -> OperatorQuestion:
        q = OperatorQuestion(
            id=f"q-{uuid4().hex[:10]}", engagement_id=engagement_id, kind=request.kind,
            reason=request.reason, detail=request.detail, options=request.options,
            task_id=task_id, capability=capability, target=target,
            source=getattr(request, "source", ""), silence_s=float(getattr(request, "silence_s", 0.0)),
        )
        with self._lock:
            self._questions[q.id] = q
            self._events[q.id] = threading.Event()
        self._emit("operator_question", engagement_id,
                   **{k: v for k, v in q.to_dict().items() if k not in ("engagement_id", "option_labels")})
        # Published last: a synchronous subscriber (the CLI prompt) may answer inside
        # this call, and the question must already be pending for that.
        self._publish_question(q)
        return q

    def _publish_question(self, q: OperatorQuestion) -> None:
        if self._bus is None:
            return
        from redops.core.events import CAPTURE_SILENT, Event
        if q.kind == KIND_CAPTURE_SILENT:
            self._bus.publish(Event(type=CAPTURE_SILENT, engagement_id=q.engagement_id,
                                    publisher="operator_input", payload=q.to_dict()))

    # answering ------------------------------------------------------------
    def answer(self, question_id: str, choice: str, value: str = "", actor: str = "operator") -> OperatorAnswer:
        """Record the operator's answer. Raises ``InvalidAnswer`` (nothing recorded) when the
        question is unknown or already answered, the choice is not offered, or a HAR path is
        missing or outside the capture directory."""
        choice = str(choice or "").strip().lower()
        with self._lock:
            q = self._questions.get(question_id)
            if q is None:
                raise InvalidAnswer(f"no question {question_id!r} is pending")
            if q.answer is not None:
                raise InvalidAnswer(f"question {question_id} was already answered ({q.answer.choice})")
            if choice not in q.options:
                raise InvalidAnswer(f"choose one of: {', '.join(q.options)}")
        resolved = ""
        if choice == IMPORT_HAR:
            if not str(value or "").strip():
                raise InvalidAnswer("give the HAR file's path (inside the capture directory)")
            resolved = self._har_resolver(str(value).strip())   # raises InvalidAnswer
        ans = OperatorAnswer(question_id, choice, resolved, actor)
        return self._record(q, ans)

    def _record(self, q: OperatorQuestion, ans: OperatorAnswer) -> OperatorAnswer:
        with self._lock:
            if q.answer is not None:           # lost a race with another answer
                return q.answer
            q.answer = ans
            ev = self._events.get(q.id)
        self._emit("operator_answer", q.engagement_id, kind=q.kind, reason=q.reason,
                   task_id=q.task_id, capability=q.capability, **ans.to_dict())
        if self._bus is not None:
            from redops.core.events import OPERATOR_ANSWERED, Event
            self._bus.publish(Event(type=OPERATOR_ANSWERED, engagement_id=q.engagement_id,
                                    publisher="operator_input",
                                    payload={**ans.to_dict(), "kind": q.kind, "reason": q.reason,
                                             "task_id": q.task_id, "capability": q.capability}))
        if ev is not None:
            ev.set()
        return ans

    def on_engagement_aborted(self, event) -> None:
        """The engagement was aborted: every question it still has open is answered
        ``abort`` so the task waiting on it stops."""
        for q in self.pending(event.engagement_id):
            if ABORT in q.options:
                actor = str((event.payload or {}).get("actor") or "engagement aborted")
                self._record(q, OperatorAnswer(q.id, ABORT, "", actor, automatic=True))

    # reading --------------------------------------------------------------
    def pending(self, engagement_id: str | None = None) -> list[OperatorQuestion]:
        with self._lock:
            return [q for q in self._questions.values()
                    if q.answer is None and engagement_id in (None, q.engagement_id)]

    def get(self, question_id: str) -> OperatorQuestion | None:
        with self._lock:
            return self._questions.get(question_id)

    def answers(self, engagement_id: str | None = None) -> list[OperatorAnswer]:
        with self._lock:
            return [q.answer for q in self._questions.values()
                    if q.answer is not None and engagement_id in (None, q.engagement_id)]

    async def wait(self, question_id: str, *, poll_s: float = 0.2,
                   stop: Callable[[], bool] | None = None) -> OperatorAnswer | None:
        """Wait for the answer without blocking the event loop. Returns None when ``stop()``
        turns true first (the engine is shutting down)."""
        with self._lock:
            ev = self._events.get(question_id)
            q = self._questions.get(question_id)
        if ev is None or q is None:
            return None
        while not ev.is_set():
            if stop is not None and stop():
                return None
            await asyncio.sleep(poll_s)
        return q.answer

    # helpers --------------------------------------------------------------
    def _emit(self, event: str, engagement_id: str, **fields) -> None:
        if self._audit is None:
            return
        try:
            self._audit.emit(event, engagement_id=engagement_id, **fields)
        except Exception:  # an audit outage must not lose the question; the ledger buffers it
            pass


def _resolve_har(value: str) -> str:
    from redops.core.traffic_sources import TrafficSourceError, resolve_har_path
    try:
        return str(resolve_har_path(value))
    except TrafficSourceError as exc:
        raise InvalidAnswer(str(exc)) from None
