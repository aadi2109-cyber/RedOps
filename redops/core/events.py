from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from uuid import uuid4

ENGAGEMENT_STARTED = "EngagementStarted"
ENGAGEMENT_COMPLETED = "EngagementCompleted"
PHASE_STARTED = "PhaseStarted"
PHASE_COMPLETED = "PhaseCompleted"
PHASE_FAILED = "PhaseFailed"
TASK_QUEUED = "TaskQueued"
TASK_STARTED = "TaskStarted"
TASK_COMPLETED = "TaskCompleted"
TASK_FAILED = "TaskFailed"
TOOL_STARTED = "ToolStarted"
TOOL_COMPLETED = "ToolCompleted"
TOOL_FAILED = "ToolFailed"
FINDING_CREATED = "FindingCreated"
FINDING_STATE_CHANGED = "FindingStateChanged"
HOST_DISCOVERED = "HostDiscovered"
PORT_MAP_UPDATED = "PortMapUpdated"
SCOPE_REJECTED = "ScopeRejected"
HTTP_REQUEST_AUTHORIZED = "HttpRequestAuthorized"
AUDIT_DEGRADED = "AuditDegraded"
BUDGET_WARNING = "BudgetWarning"
BUDGET_HALTED = "BudgetHalted"
AUDIT_RECOVERED = "AuditRecovered"
POLICY_BLOCKED = "PolicyBlocked"
OPTION_SANITIZED = "OptionSanitized"
GATE_REQUIRED = "GateRequired"
OPERATOR_APPROVED = "OperatorApproved"
OPERATOR_ABORTED = "OperatorAborted"
OPERATOR_DECLINED = "OperatorDeclined"
OPERATOR_GUIDED = "OperatorGuided"
OPERATOR_PIVOTED = "OperatorPivoted"
LLM_ROUTED = "LLMRouted"
LLM_COMPLETED = "LLMCompleted"
PLAN_GENERATED = "PlanGenerated"
MEMORY_UPDATED = "MemoryUpdated"
TASK_RANKED = "TaskRanked"
GOAL_ACHIEVED = "GoalAchieved"
GOAL_UNACHIEVED = "GoalUnachieved"
GOAL_CHECK_FAILED = "GoalCheckFailed"
OBJECTIVE_STARTED = "ObjectiveStarted"
OBJECTIVE_COMPLETED = "ObjectiveCompleted"
INVESTIGATION_COMPLETED = "InvestigationCompleted"
OBJECTIVE_FAILED = "ObjectiveFailed"
FAILURE_ESCALATED = "FailureEscalated"
PARALLEL_GROUP_STARTED = "ParallelGroupStarted"
PARALLEL_GROUP_COMPLETE = "ParallelGroupComplete"
CAPABILITY_UNAVAILABLE = "CapabilityUnavailable"
# A passive capture (proxy / HAR) has nothing to analyze; the operator is asked what to do.
CAPTURE_SILENT = "CaptureSilent"
# The operator answered a question raised through core.operator_input.
OPERATOR_ANSWERED = "OperatorAnswered"
# One decision about a discovered host: scheduled for scanning, or skipped with the reason.
HOST_FANOUT = "HostFanout"
# The model proposed a workflow. It is saved and cannot run; the operator may install it now (see workflows.registry).
WORKFLOW_PROPOSED = "WorkflowProposed"

ALL_EVENT_TYPES = [
    ENGAGEMENT_STARTED, ENGAGEMENT_COMPLETED, INVESTIGATION_COMPLETED,
    PHASE_STARTED, PHASE_COMPLETED, PHASE_FAILED,
    TASK_QUEUED, TASK_STARTED, TASK_COMPLETED, TASK_FAILED, TASK_RANKED,
    TOOL_STARTED, TOOL_COMPLETED, TOOL_FAILED,
    FINDING_CREATED, FINDING_STATE_CHANGED,
    HOST_DISCOVERED, PORT_MAP_UPDATED,
    SCOPE_REJECTED, HTTP_REQUEST_AUTHORIZED, AUDIT_DEGRADED, AUDIT_RECOVERED, BUDGET_WARNING, BUDGET_HALTED, POLICY_BLOCKED, OPTION_SANITIZED, GATE_REQUIRED,
    OPERATOR_APPROVED, OPERATOR_DECLINED, OPERATOR_ABORTED, OPERATOR_GUIDED, OPERATOR_PIVOTED,
    LLM_ROUTED, LLM_COMPLETED, PLAN_GENERATED, MEMORY_UPDATED,
    GOAL_ACHIEVED, GOAL_UNACHIEVED, GOAL_CHECK_FAILED,
    OBJECTIVE_STARTED, OBJECTIVE_COMPLETED, OBJECTIVE_FAILED,
    FAILURE_ESCALATED, PARALLEL_GROUP_STARTED, PARALLEL_GROUP_COMPLETE,
    CAPABILITY_UNAVAILABLE, CAPTURE_SILENT, OPERATOR_ANSWERED, HOST_FANOUT, WORKFLOW_PROPOSED,
]


@dataclass
class Event:
    type: str
    engagement_id: str
    publisher: str
    payload: dict
    id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    correlation_id: str | None = None
