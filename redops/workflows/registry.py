"""
registry.py — the workflows an operator has installed, and the proposals waiting for approval.

Installed workflows are the ``*.yaml`` files of ``~/.redops/workflows`` (or ``REDOPS_WORKFLOWS_DIR``). Only
the operator puts files there: by hand, or with ``redops workflow approve``. A workflow the model proposes is
validated and saved under ``proposed/``, which nothing runs from, until the operator approves it. The model
cannot write to the installed directory and cannot approve its own proposal.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from redops.workflows.loader import WorkflowError, load_file, load_text
from redops.workflows.model import Workflow

MAX_PENDING = 20
_SAFE_ID = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")

Audit = Callable[..., None]


def workflows_dir() -> Path:
    override = os.environ.get("REDOPS_WORKFLOWS_DIR")
    return Path(override).expanduser() if override else Path.home() / ".redops" / "workflows"


def proposals_dir() -> Path:
    return workflows_dir() / "proposed"


@dataclass
class Registry:
    workflows: dict[str, Workflow] = field(default_factory=dict)
    errors: list[tuple[str, str]] = field(default_factory=list)    # (file, message)

    def get(self, workflow_id: str) -> Workflow | None:
        return self.workflows.get(workflow_id) if isinstance(workflow_id, str) else None


def load_registry() -> Registry:
    """Read every installed workflow. A broken file is reported and skipped, never fatal."""
    reg = Registry()
    directory = workflows_dir()
    if not directory.is_dir():
        return reg
    for path in sorted(directory.glob("*.yaml")):
        try:
            wf = load_file(path)
        except WorkflowError as exc:
            reg.errors.append((str(path), str(exc)))
            continue
        if wf.id in reg.workflows:
            reg.errors.append((str(path), f"{path}: workflow id {wf.id!r} is already defined by "
                                          f"{reg.workflows[wf.id].source}"))
            continue
        reg.workflows[wf.id] = wf
    return reg


# ── proposals ──────────────────────────────────────────────────────────────

@dataclass
class Proposal:
    id: str
    sha256: str
    proposed_at: str
    proposed_by: str
    engagement_id: str
    path: Path
    workflow: Workflow | None = None
    error: str = ""            # set when the saved file no longer validates


def _meta_path(pid: str) -> Path:
    return proposals_dir() / f"{pid}.json"


def propose(text: str, *, engagement_id: str = "", proposed_by: str = "model", audit: Audit | None = None) -> Proposal:
    """Validate ``text`` and save it as a pending proposal. Raises WorkflowError with the reason.

    Nothing here installs or runs anything."""
    wf = load_text(text, source="proposed workflow")
    if wf.id in load_registry().workflows:
        raise WorkflowError(f"a workflow with id {wf.id!r} is already installed; choose another id")
    directory = proposals_dir()
    if (directory / f"{wf.id}.yaml").exists():
        raise WorkflowError(f"a proposal with id {wf.id!r} is already waiting for the operator")
    if directory.is_dir() and len(list(directory.glob("*.yaml"))) >= MAX_PENDING:
        raise WorkflowError(f"{MAX_PENDING} proposals are already waiting for the operator")
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{wf.id}.yaml"
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    _meta_path(wf.id).write_text(json.dumps({"sha256": sha, "proposed_at": now, "proposed_by": proposed_by,
                                             "engagement_id": engagement_id}), encoding="utf-8")
    if audit:
        audit("workflow_proposed", engagement_id=engagement_id, workflow=wf.id, sha256=sha,
              max_runs=wf.max_runs, proposed_by=proposed_by)
    return Proposal(wf.id, sha, now, proposed_by, engagement_id, path, wf)


def list_proposals() -> list[Proposal]:
    out: list[Proposal] = []
    directory = proposals_dir()
    if not directory.is_dir():
        return out
    for path in sorted(directory.glob("*.yaml")):
        pid = path.stem
        meta: dict = {}
        try:
            meta = json.loads(_meta_path(pid).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
        prop = Proposal(pid, str(meta.get("sha256", "")), str(meta.get("proposed_at", "")),
                        str(meta.get("proposed_by", "")), str(meta.get("engagement_id", "")), path)
        try:
            prop.workflow = load_file(path)
        except WorkflowError as exc:
            prop.error = str(exc)
        out.append(prop)
    return out


def get_proposal(pid: str) -> Proposal:
    if not isinstance(pid, str) or not _SAFE_ID.match(pid):
        raise WorkflowError(f"{pid!r} is not a workflow id")
    for prop in list_proposals():
        if prop.id == pid:
            return prop
    raise WorkflowError(f"no proposal with id {pid!r}")


def approve(pid: str, *, actor: str = "operator", audit: Audit | None = None,
            expect_sha256: str = "") -> Workflow:
    """Install a pending proposal. The file is validated again as it is on disk now, and the hash that
    was approved is recorded; an edit made after it was proposed is allowed but is recorded as such.

    ``expect_sha256``: the hash of the file the operator was shown. If the file on disk is no longer that one
    (it changed while the operator was deciding), nothing is installed."""
    prop = get_proposal(pid)
    if prop.workflow is None:
        raise WorkflowError(f"the proposal no longer validates: {prop.error}")
    if expect_sha256 and prop.workflow.sha256 != expect_sha256:
        raise WorkflowError(f"the file for {pid!r} changed after it was shown to you; review it again")
    target = workflows_dir() / f"{pid}.yaml"
    if target.exists() or pid in load_registry().workflows:
        raise WorkflowError(f"a workflow with id {pid!r} is already installed")
    workflows_dir().mkdir(parents=True, exist_ok=True)
    prop.path.replace(target)
    _meta_path(pid).unlink(missing_ok=True)
    if audit:
        audit("workflow_approved", engagement_id=prop.engagement_id, workflow=pid, sha256=prop.workflow.sha256,
              modified_since_proposal=bool(prop.sha256 and prop.sha256 != prop.workflow.sha256), actor=actor,
              max_runs=prop.workflow.max_runs, proposed_by=prop.proposed_by)
    return prop.workflow


def reject(pid: str, *, actor: str = "operator", audit: Audit | None = None) -> None:
    prop = get_proposal(pid)
    prop.path.unlink(missing_ok=True)
    _meta_path(pid).unlink(missing_ok=True)
    if audit:
        audit("workflow_rejected", engagement_id=prop.engagement_id, workflow=pid, sha256=prop.sha256, actor=actor)
