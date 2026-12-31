"""model.py — the validated shape of a workflow file."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Hard ceilings, enforced when a file loads. A file cannot ask for more.
MAX_FILE_BYTES = 64 * 1024
MAX_NODES = 100
MAX_DEPTH = 6
MAX_ITEMS_CAP = 50          # foreach max_items
MAX_ROUNDS_CAP = 10         # repeat_until max_rounds
MAX_OPTIONS = 10            # declared options per file
MAX_LIST_ITEMS = 20         # items in a list option
MAX_OPTION_TEXT = 100       # characters in a text option value
MAX_TOTAL_RUNS = 500        # most capability runs one workflow may ever ask for
AGENT_ITERATIONS_CAP = 10   # agent max_iterations: model replies one narrow agent may use
AGENT_TOOL_CALLS_CAP = 20   # agent max_tool_calls: capability runs one narrow agent may cause
AGENT_MAX_CAPABILITIES = 6  # capabilities one narrow agent may be given
AGENT_MAX_KNOWLEDGE = 3     # knowledge packs one narrow agent may be given
AGENT_TEXT_LIMIT = 300      # characters of objective and done_when


@dataclass
class Param:
    """One declared option of a workflow: a parameter the operator or the model may set when it starts."""
    name: str
    type: str                            # int | string | bool | list
    of: str = ""                         # list items: int | string
    default: Any = None
    required: bool = False               # no default: the caller must give a value
    description: str = ""
    choices: tuple = ()                  # allowed values (string, or the items of a string list)
    min: int | None = None               # int, or the items of an int list
    max: int | None = None
    max_items: int = 10                  # list


@dataclass
class Node:
    id: str                              # operator's name, or generated (step-1, foreach-2 ...)
    when: Any = None                     # parsed condition, or None
    when_text: str = ""
    otherwise: list["Node"] = field(default_factory=list)   # `else:` — runs when `when` is false
    line: int = 0


@dataclass
class Step(Node):
    capability: str = ""
    tool: str = ""                       # pin to one tool; "" = the engine picks
    options: dict = field(default_factory=dict)       # `with:`; may hold {placeholders}
    then: list[Node] = field(default_factory=list)         # when the step produced usable output
    on_failure: list[Node] = field(default_factory=list)   # when it failed or was blocked


@dataclass
class Agent(Node):
    """One narrow job for the model: an objective, a short tool list, its own notes and hard ceilings."""
    objective: str = ""                  # literal text, never filled from findings
    done_when: str = ""
    capabilities: list[str] = field(default_factory=list)
    knowledge: list[str] = field(default_factory=list)      # knowledge pack names for this job only
    max_iterations: int = 0
    max_tool_calls: int = 0
    then: list[Node] = field(default_factory=list)         # when the agent finished its objective
    on_failure: list[Node] = field(default_factory=list)   # when it failed (or could not start a tool)


@dataclass
class Foreach(Node):
    query: Any = None                    # parsed findings(...) call
    query_text: str = ""
    var: str = "item"
    max_items: int = 0
    body: list[Node] = field(default_factory=list)


@dataclass
class Repeat(Node):
    until: Any = None
    until_text: str = ""
    max_rounds: int = 0
    values: list = field(default_factory=list)   # per-round values -> round.value
    body: list[Node] = field(default_factory=list)


@dataclass
class Workflow:
    id: str
    name: str
    description: str
    steps: list[Node]
    max_runs: int                        # most capability runs this file can ever cause
    source: str = ""
    sha256: str = ""                     # of the file text: what an operator approved is what runs
    params: dict = field(default_factory=dict)    # declared options: name -> Param
    values: dict = field(default_factory=dict)    # the options this run uses (defaults filled in), see options.bind


def walk(nodes: list[Node]):
    """Every node, depth first."""
    for n in nodes:
        yield n
        yield from walk(n.otherwise)
        if isinstance(n, (Step, Agent)):
            yield from walk(n.then)
            yield from walk(n.on_failure)
        elif isinstance(n, (Foreach, Repeat)):
            yield from walk(n.body)
