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
MAX_TOTAL_RUNS = 500        # most capability runs one workflow may ever ask for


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


def walk(nodes: list[Node]):
    """Every node, depth first."""
    for n in nodes:
        yield n
        yield from walk(n.otherwise)
        if isinstance(n, Step):
            yield from walk(n.then)
            yield from walk(n.on_failure)
        elif isinstance(n, (Foreach, Repeat)):
            yield from walk(n.body)
