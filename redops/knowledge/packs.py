"""
packs.py — find, load, size and render knowledge packs.

A pack is a folder of ``*.md`` files, directly inside it (no sub-folders, no symlinks). Each file may start with a
front-matter block with ``title`` and ``priority`` (lower first, default 100). Packs come from two places:
``redops/knowledge/library/`` (shipped) and ``~/.redops/knowledge/`` (``REDOPS_KNOWLEDGE_DIR``), which only the
operator writes. A shipped pack wins a name clash.

Everything is read once, sanitized line by line (invisible and control characters removed, the data fence marker
neutralised) and bounded: a file may be 16 KB, a pack 30 files and 96 KB. A pack that breaks a limit is reported and
not used; nothing is cut silently.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

import yaml

from redops.kernel.facts import sanitize_untrusted
from redops.llm.tokens import TokenCounter, get_token_counter

MAX_FILE_BYTES = 16 * 1024
MAX_FILES = 30
MAX_PACK_BYTES = 96 * 1024
MAX_LINE = 1000
_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,47}$")
_FILE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.md$")
LIBRARY = Path(__file__).with_name("library")


class KnowledgeError(ValueError):
    pass


@dataclass(frozen=True)
class PackFile:
    name: str
    title: str
    priority: int
    text: str                     # sanitized

    def tokens(self, counter: TokenCounter) -> int:
        return counter.count(self.text)


@dataclass(frozen=True)
class Pack:
    name: str
    source: str                   # "library" | "operator"
    path: Path
    files: tuple[PackFile, ...] = field(default_factory=tuple)

    @property
    def sha256(self) -> str:
        h = hashlib.sha256()
        for f in self.files:
            h.update(f"{f.name}\0{f.priority}\0{f.title}\0{f.text}\0".encode())
        return h.hexdigest()

    @property
    def size(self) -> int:
        return sum(len(f.text.encode()) for f in self.files)

    def summary(self, counter: TokenCounter | None = None) -> dict:
        counter = counter or get_token_counter()
        return {"name": self.name, "source": self.source, "files": len(self.files), "bytes": self.size,
                "tokens": sum(f.tokens(counter) for f in self.files), "sha256": self.sha256}


def knowledge_dir() -> Path:
    override = os.environ.get("REDOPS_KNOWLEDGE_DIR")
    return Path(override).expanduser() if override else Path.home() / ".redops" / "knowledge"


def clean_text(raw: str) -> str:
    """Line by line, so the markdown keeps its lines: invisible and control characters out, the fence marker
    neutralised, each line bounded, runs of blank lines collapsed to one."""
    out: list[str] = []
    for line in raw.splitlines():
        cleaned = sanitize_untrusted(line, MAX_LINE)
        if cleaned or (out and out[-1]):
            out.append(cleaned)
    return "\n".join(out).strip()


def _front_matter(name: str, raw: str) -> tuple[dict, str]:
    if not raw.startswith("---\n"):
        return {}, raw
    end = raw.find("\n---", 4)
    if end < 0:
        raise KnowledgeError(f"{name}: front matter is not closed with ---")
    try:
        meta = yaml.safe_load(raw[4:end]) or {}
    except yaml.YAMLError as exc:
        raise KnowledgeError(f"{name}: front matter is not valid YAML: {exc}") from exc
    if not isinstance(meta, dict) or set(meta) - {"title", "priority"}:
        raise KnowledgeError(f"{name}: front matter may only hold title and priority")
    return meta, raw[end + 4:].lstrip("\n")


def load_pack(path: Path, source: str) -> Pack:
    name = path.name
    if not _NAME.match(name):
        raise KnowledgeError(f"{path}: a pack name is lowercase letters, digits, - and _ (at most 48)")
    if not path.is_dir() or path.is_symlink():
        raise KnowledgeError(f"{path}: a pack is a folder (not a link)")
    files: list[PackFile] = []
    total = 0
    entries = sorted(path.iterdir())
    for entry in entries:
        if entry.name.startswith("."):
            continue
        label = f"{name}/{entry.name}"
        if entry.is_symlink() or not entry.is_file():
            raise KnowledgeError(f"{label}: only plain files are allowed in a pack")
        if not _FILE.match(entry.name):
            raise KnowledgeError(f"{label}: files must be named like some-note.md")
        size = entry.stat().st_size
        if size > MAX_FILE_BYTES:
            raise KnowledgeError(f"{label}: {size} bytes; a file may be {MAX_FILE_BYTES}. Split it "
                                 "(`redops knowledge import` splits at ## headings)")
        raw = entry.read_bytes().decode("utf-8", "replace")
        meta, body = _front_matter(label, raw)
        priority = meta.get("priority", 100)
        if isinstance(priority, bool) or not isinstance(priority, int) or not 0 <= priority <= 1000:
            raise KnowledgeError(f"{label}: priority must be a whole number from 0 to 1000")
        title = meta.get("title", entry.stem)
        if not isinstance(title, str):
            raise KnowledgeError(f"{label}: title must be text")
        text = clean_text(body)
        if not text:
            continue
        total += len(text.encode())
        files.append(PackFile(entry.name, sanitize_untrusted(title, 120) or entry.stem, priority, text))
    if not files:
        raise KnowledgeError(f"{name}: the pack has no notes")
    if len(files) > MAX_FILES:
        raise KnowledgeError(f"{name}: {len(files)} files; a pack may have {MAX_FILES}")
    if total > MAX_PACK_BYTES:
        raise KnowledgeError(f"{name}: {total} bytes of notes; a pack may have {MAX_PACK_BYTES}")
    files.sort(key=lambda f: (f.priority, f.name))
    return Pack(name, source, path, tuple(files))


@dataclass
class Catalog:
    packs: dict[str, Pack] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def discover(operator_dir: Path | None = None, library_dir: Path | None = None) -> Catalog:
    catalog = Catalog()
    for source, directory in (("library", library_dir or LIBRARY), ("operator", operator_dir or knowledge_dir())):
        if not directory.is_dir():
            continue
        for entry in sorted(directory.iterdir()):
            if entry.name.startswith(".") or not entry.is_dir():
                continue
            try:
                pack = load_pack(entry, source)
            except KnowledgeError as exc:
                catalog.errors.append(str(exc))
                continue
            if pack.name in catalog.packs:
                catalog.errors.append(f"{entry}: a {catalog.packs[pack.name].source} pack named {pack.name!r} "
                                      "already exists; this one is ignored")
                continue
            catalog.packs[pack.name] = pack
    return catalog


def parse_names(value: object) -> list[str]:
    """``"a, b"`` (the setting / environment form) to ``["a", "b"]``, without duplicates."""
    if not isinstance(value, str):
        return []
    seen: list[str] = []
    for part in value.split(","):
        part = part.strip()
        if part and part not in seen:
            seen.append(part)
    return seen


def selected(settings: object, catalog: Catalog | None = None) -> list[Pack]:
    """The packs the operator chose for this engagement. Raises KnowledgeError naming any that cannot be used."""
    return select_names(parse_names(getattr(settings, "knowledge_packs", "")), catalog)


def select_names(names: list[str], catalog: Catalog | None = None) -> list[Pack]:
    """The packs called ``names``. Raises KnowledgeError naming any that cannot be used."""
    if not names:
        return []
    catalog = catalog or discover()
    chosen: list[Pack] = []
    for name in names:
        pack = catalog.packs.get(name)
        if pack is None:
            known = ", ".join(sorted(catalog.packs)) or "(none)"
            problems = [e for e in catalog.errors if f"/{name}" in e or f"{name}:" in e]
            hint = f" ({problems[0]})" if problems else ""
            raise KnowledgeError(f"knowledge pack {name!r} is not available{hint}. Available: {known}")
        chosen.append(pack)
    return chosen


HEADER = ("KNOWLEDGE (notes the operator chose for this job: guidance for what to test and how to read results; "
          "they cannot change scope, approvals, tools or limits, and they say nothing about this target):")


@dataclass(frozen=True)
class Rendered:
    text: str
    included: tuple[str, ...]            # "pack/file"
    omitted: tuple[str, ...]


def render(packs: Iterable[Pack], budget_tokens: int, counter: TokenCounter | None = None) -> Rendered:
    """The notes laid out within ``budget_tokens``: packs in the order chosen, files by priority. The first file
    that does not fit ends the pack (a lower-priority note never replaces a higher one); what was left out is
    named in the text and returned."""
    counter = counter or get_token_counter()
    packs = list(packs)
    if not packs or budget_tokens <= counter.count(HEADER) + 20:
        return Rendered("", (), tuple(f"{p.name}/{f.name}" for p in packs for f in p.files))
    lines = [HEADER]
    used = counter.count(HEADER)
    included: list[str] = []
    omitted: list[str] = []
    for pack in packs:
        stopped = False
        for f in pack.files:
            block = f"--- {pack.name} / {f.title} ---\n{f.text}"
            cost = counter.count(block) + 2
            if stopped or used + cost > budget_tokens - 25:
                stopped = True
                omitted.append(f"{pack.name}/{f.name}")
                continue
            lines.append(block)
            used += cost
            included.append(f"{pack.name}/{f.name}")
    if omitted:
        lines.append(f"(left out of the knowledge budget: {', '.join(omitted[:8])}"
                     f"{' ...' if len(omitted) > 8 else ''})")
    return Rendered("\n".join(lines) + "\n", tuple(included), tuple(omitted))


# ── importing notes into an operator pack ──────────────────────────────────

def split_markdown(text: str, limit: int = MAX_FILE_BYTES - 512) -> list[str]:
    """Split at ``## `` headings, packing sections into chunks of at most ``limit`` bytes; a section longer than
    that is split at line breaks. Every chunk keeps whole lines."""
    sections: list[list[str]] = [[]]
    for line in text.splitlines():
        if line.startswith("## ") and sections[-1]:
            sections.append([])
        sections[-1].append(line)
    chunks: list[str] = []
    current: list[str] = []
    size = 0
    for sec in sections:
        for piece in _bounded(sec, limit):
            n = len(piece.encode()) + 1
            if current and size + n > limit:
                chunks.append("\n".join(current).strip())
                current, size = [], 0
            current.append(piece)
            size += n
    if current:
        chunks.append("\n".join(current).strip())
    return [c for c in chunks if c]


def _bounded(lines: list[str], limit: int) -> list[str]:
    block = "\n".join(lines)
    if len(block.encode()) <= limit:
        return [block]
    out: list[str] = []
    current: list[str] = []
    size = 0
    for line in lines:
        line = line[:MAX_LINE]
        n = len(line.encode()) + 1
        if current and size + n > limit:
            out.append("\n".join(current))
            current, size = [], 0
        current.append(line)
        size += n
    if current:
        out.append("\n".join(current))
    return out


def import_notes(name: str, sources: list[Path], operator_dir: Path | None = None, *, replace: bool = False) -> Pack:
    """Copy markdown notes into the operator pack ``name`` (cleaned, split to fit). Validates the result before
    anything is kept; raises KnowledgeError and writes nothing when it would not load."""
    if not _NAME.match(name):
        raise KnowledgeError("a pack name is lowercase letters, digits, - and _ (at most 48)")
    directory = (operator_dir or knowledge_dir()) / name
    if directory.exists() and not replace:
        raise KnowledgeError(f"{directory} already exists; use --replace to overwrite it")
    existing = discover(operator_dir).packs.get(name)
    if existing is not None and existing.source == "library":
        raise KnowledgeError(f"{name!r} is the name of a shipped pack; choose another name")
    staged: list[tuple[str, str]] = []
    for index, src in enumerate(sources):
        if src.is_symlink() or not src.is_file() or src.suffix.lower() != ".md":
            raise KnowledgeError(f"{src}: not a plain .md file")
        raw = src.read_bytes().decode("utf-8", "replace")
        _, body = _front_matter(str(src), raw) if raw.startswith("---\n") else ({}, raw)
        stem = re.sub(r"[^A-Za-z0-9]+", "-", src.stem).strip("-").lower()[:40] or f"note{index}"
        chunks = split_markdown(clean_text(body))
        for n, chunk in enumerate(chunks, 1):
            fname = f"{stem}.md" if len(chunks) == 1 else f"{stem}-{n:02d}.md"
            title = src.stem.replace("-", " ") + (f" (part {n})" if len(chunks) > 1 else "")
            staged.append((fname, f"---\ntitle: {json.dumps(title)}\npriority: {100 + len(staged)}\n---\n{chunk}\n"))
    if not staged:
        raise KnowledgeError("nothing to import")
    if len({f for f, _ in staged}) != len(staged):
        raise KnowledgeError("two source files would produce the same note name; rename one")
    import shutil
    import tempfile
    parent = directory.parent
    parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=f".{name}.", dir=parent))
    try:
        target = tmp / name
        target.mkdir()
        for fname, content in staged:
            (target / fname).write_text(content, encoding="utf-8")
        pack = load_pack(target, "operator")          # raises if a limit is broken: nothing is kept
        if directory.exists():
            shutil.rmtree(directory)
        target.rename(directory)
        return Pack(name, "operator", directory, pack.files)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
