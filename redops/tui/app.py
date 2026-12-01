"""RedOps terminal UI (Textual).

Screens:
  EngagementsScreen  list of engagements; n = new, enter = open, q = quit
  NewEngagementModal target, scope file, runbook, goal -> starts a run
  PreflightModal     the plan (scope, hosts/ports, phases, active/passive, gates, budget) the
                     operator must confirm before anything runs
  EngagementScreen   tabs: Findings (by priority), Investigations, Gates, Tasks, Status, Log
                     Gates: y = approve, n = decline the selected gate; c = cancel the engagement

The engagement runs in a worker thread through redops.runtime.run_engagement.
Gates never block that thread: they are queued and answered here.
"""
from __future__ import annotations

from pathlib import Path

from textual import work
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen, Screen
from textual.widgets import Button, DataTable, Footer, Header, Input, Label, RichLog, Static, TabbedContent, TabPane

from redops.tui.state import GateQueue, finding_rows, investigation_rows, plan_for, status_lines, task_rows

GATES = GateQueue()
_ACTIVE: dict = {}  # engagement_id -> {"status": str}
STATES: dict = {}   # engagement_id -> EngagementState


def _settings():
    from redops.config import get_settings
    return get_settings()


def _load_engagements() -> list[tuple]:
    from redops.main import init_schema
    from redops.models import EngagementRecord
    init_schema()
    import json
    rows = []
    for e in EngagementRecord.select().order_by(EngagementRecord.id.desc()):
        meta = json.loads(e.metadata_json or "{}")
        rows.append((e.engagement_id, e.name, str(meta.get("runbook_id", "")), e.status or ""))
    return rows


def _load_findings(engagement_id: str) -> list[dict]:
    from redops.core.memory_manager import MemoryManager
    from redops.persistence import KERNEL, store_path
    mm = MemoryManager(db_path=store_path(_settings(), KERNEL))
    return mm.get_findings(engagement_id=engagement_id)


class NewEngagementModal(ModalScreen[str | None]):
    BINDINGS = [("escape", "dismiss(None)", "Cancel")]

    def compose(self) -> ComposeResult:
        with Vertical(id="new-form"):
            yield Label("New engagement")
            yield Input(placeholder="target (e.g. http://localhost:32768)", id="target")
            yield Input(placeholder="scope file (e.g. dvwa_scope.yaml)", id="scope")
            yield Input(value="full-pentest", placeholder="runbook", id="runbook")
            yield Input(placeholder="goal (optional)", id="goal")
            with Horizontal():
                yield Button("Start", variant="success", id="start")
                yield Button("Cancel", id="cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
            return
        target = self.query_one("#target", Input).value.strip()
        scope = self.query_one("#scope", Input).value.strip()
        if not target or not scope:
            self.notify("Target and scope file are required", severity="error")
            return
        if any(s.get("status") == "running" for s in _ACTIVE.values()):
            self.notify("An engagement is already running", severity="error")
            return
        values = dict(target=target, scope=scope,
                      runbook=self.query_one("#runbook", Input).value.strip() or "full-pentest",
                      goal=self.query_one("#goal", Input).value.strip())
        self.dismiss(values)


class PreflightModal(ModalScreen[bool]):
    """Shows the plan; the operator confirms (or cancels) before any probe is sent."""
    BINDINGS = [("escape", "dismiss(False)", "Cancel")]

    def __init__(self, plan) -> None:
        super().__init__()
        self.plan = plan

    def compose(self) -> ComposeResult:
        with Vertical(id="preflight"):
            yield Label("Engagement plan - nothing has been sent yet")
            yield Static(self.plan.render(), id="plan-text")
            with Horizontal():
                label = "Confirm and start" if self.plan.requires_confirmation else "Start"
                yield Button(label, variant="success", id="confirm", disabled=not self.plan.target_in_scope)
                yield Button("Cancel", id="cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "confirm")


class EngagementScreen(Screen):
    BINDINGS = [("y", "answer(True)", "Approve gate"), ("n", "answer(False)", "Decline gate"),
                ("c", "cancel_run", "Cancel run"),
                ("escape", "app.pop_screen", "Back"), ("r", "refresh_now", "Refresh")]

    def __init__(self, engagement_id: str) -> None:
        super().__init__()
        self.engagement_id = engagement_id

    def compose(self) -> ComposeResult:
        yield Header()
        with TabbedContent():
            with TabPane("Findings", id="tab-findings"):
                yield DataTable(id="findings", cursor_type="row")
            with TabPane("Investigations", id="tab-invest"):
                yield DataTable(id="invest", cursor_type="row")
            with TabPane("Gates", id="tab-gates"):
                yield DataTable(id="gates", cursor_type="row")
            with TabPane("Tasks", id="tab-tasks"):
                yield DataTable(id="tasks", cursor_type="row")
            with TabPane("Status", id="tab-status"):
                yield Static("", id="status")
            with TabPane("Log", id="tab-log"):
                yield RichLog(id="log", wrap=True, highlight=False)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#findings", DataTable).add_columns("priority", "severity", "type", "title", "state", "target")
        self.query_one("#invest", DataTable).add_columns("finding", "playbook", "status", "steps run", "awaiting approval")
        self.query_one("#gates", DataTable).add_columns("phase", "reason")
        self.query_one("#tasks", DataTable).add_columns("capability", "result", "kind", "findings", "failed ops", "detail")
        self.set_interval(2.0, self.refresh_tables)
        self.refresh_tables()

    def action_refresh_now(self) -> None:
        self.refresh_tables()

    def refresh_tables(self) -> None:
        table = self.query_one("#findings", DataTable)
        table.clear()
        for score, sev, ftype, title, state, target in finding_rows(_load_findings(self.engagement_id)):
            table.add_row(f"{score:.3f}", sev, ftype, title[:70], state, target[:50])

        inv = self.query_one("#invest", DataTable)
        inv.clear()
        for row in investigation_rows(Path(_settings().operator_log_path), self.engagement_id):
            inv.add_row(*row)

        gates = self.query_one("#gates", DataTable)
        gates.clear()
        for g in GATES.pending(self.engagement_id):
            gates.add_row(g.phase, g.reason[:80], key=g.phase)

        state = STATES.get(self.engagement_id)
        tasks = self.query_one("#tasks", DataTable)
        tasks.clear()
        if state is not None:
            for row in task_rows(state):
                tasks.add_row(*row)
            self.query_one("#status", Static).update("\n".join(status_lines(state)))

        log = self.query_one("#log", RichLog)
        log.clear()
        log_path = Path(_settings().operator_log_path)
        if log_path.exists():
            lines = [l for l in log_path.read_text(encoding="utf-8").splitlines() if self.engagement_id in l]
            for line in lines[-200:]:
                log.write(line)

    def action_cancel_run(self) -> None:
        state = STATES.get(self.engagement_id)
        if state is None or not state.request_cancel("operator (tui)"):
            self.notify("Nothing running to cancel", severity="warning")
            return
        self.notify("Cancel requested: running tools are being stopped", severity="warning")
        self.refresh_tables()

    def action_answer(self, approve: bool) -> None:
        gates = self.query_one("#gates", DataTable)
        if gates.row_count == 0:
            self.notify("No gate pending", severity="warning")
            return
        row_key = gates.coordinate_to_cell_key(gates.cursor_coordinate).row_key
        phase = str(row_key.value)
        if GATES.decide(self.engagement_id, phase, approve):
            self.notify(f"{'Approved' if approve else 'Declined'}: {phase}")
            self.refresh_tables()


class EngagementsScreen(Screen):
    BINDINGS = [("n", "new", "New"), ("enter", "open_selected", "Open"), ("r", "reload", "Reload")]

    def compose(self) -> ComposeResult:
        yield Header()
        yield DataTable(id="engagements", cursor_type="row")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#engagements", DataTable).add_columns("engagement", "target", "runbook", "status")
        self.action_reload()

    def action_reload(self) -> None:
        table = self.query_one("#engagements", DataTable)
        table.clear()
        for row in _load_engagements():
            table.add_row(*row, key=row[0])

    def action_new(self) -> None:
        self.app.push_screen(NewEngagementModal(), self._on_new)

    def _on_new(self, values: dict | None) -> None:
        if not values:
            return
        try:
            plan = plan_for(values, _settings())
        except Exception as exc:
            self.notify(f"Cannot build the plan: {exc}", severity="error")
            return
        self.app.push_screen(PreflightModal(plan), lambda ok: self._on_confirmed(ok, values, plan))

    def _on_confirmed(self, ok: bool | None, values: dict, plan) -> None:
        if not ok:
            self.notify("Not started; nothing was run")
            return
        from redops.preflight import Confirmation
        self.start_run(values, Confirmation(plan.digest, "operator(tui)"))

    @work(thread=True, exclusive=False)
    def start_run(self, values: dict, confirmation=None) -> None:
        from redops.main import load_scope
        from redops.operator_view import EngagementState, verdict
        from redops.runtime import run_engagement
        scope_path = Path(values["scope"])
        engagement_id = None
        try:
            from uuid import uuid4
            engagement_id = f"eng-{uuid4().hex[:8]}"
            _ACTIVE[engagement_id] = {"status": "running"}
            state = STATES[engagement_id] = EngagementState(engagement_id)
            self.app.call_from_thread(self._open_engagement, engagement_id)
            summary = run_engagement(
                target=values["target"],
                scope_definition=load_scope(scope_path),
                scope_path=scope_path,
                runbook=values["runbook"],
                goal=values["goal"],
                engagement_id=engagement_id, confirmation=confirmation, state=state,
                gate_handler=lambda e, o: GATES.raise_gate(
                    e.engagement_id, str(e.payload.get("phase", e.payload.get("reason", "?"))),
                    str(e.payload.get("reason", "")), o),
            )
            outcome, note = verdict(summary, state)
            incomplete = outcome != "complete"
            _ACTIVE[engagement_id]["status"] = (
                f"{summary['status']} (INCOMPLETE: {'; '.join(note)})" if note else summary["status"]
            )
            self.app.call_from_thread(
                self.notify, f"{engagement_id}: {_ACTIVE[engagement_id]['status']}",
                severity="warning" if incomplete else "information",
            )
        except Exception as exc:
            if engagement_id:
                _ACTIVE[engagement_id]["status"] = "failed"
            self.app.call_from_thread(self.notify, f"Run failed: {exc}", severity="error")

    def _open_engagement(self, engagement_id: str) -> None:
        self.app.push_screen(EngagementScreen(engagement_id))

    def action_open_selected(self) -> None:
        table = self.query_one("#engagements", DataTable)
        if table.row_count == 0:
            return
        row_key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key
        self.app.push_screen(EngagementScreen(str(row_key.value)))


class RedOpsApp(App):
    TITLE = "RedOps"
    CSS = "#preflight { padding: 1 2; width: 100; height: auto; max-height: 90%; border: round $accent; background: $surface; overflow-y: auto; } #new-form { padding: 1 2; width: 70; height: auto; border: round $accent; background: $surface; } #new-form Input { margin-bottom: 1; } #new-form Horizontal { height: auto; }"
    BINDINGS = [("q", "quit", "Quit")]

    def on_mount(self) -> None:
        self.push_screen(EngagementsScreen())


def main() -> None:
    RedOpsApp().run()


if __name__ == "__main__":
    main()
