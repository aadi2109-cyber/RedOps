# Knowledge packs

A knowledge pack is a small set of markdown notes you give the model for one job: what to look for, in what order,
how to read the results, how to write a finding up. The model does better with a few good notes for a narrow task
than with a general prompt. The notes are yours: they are guidance, not authority.

```
redops knowledge list                          # the packs you can use
redops knowledge show error-based-sqli         # exactly what the model would be given
redops plan --target T --scope S --knowledge error-based-sqli
redops start --target T --scope S --knowledge error-based-sqli --knowledge my-notes
```

`REDOPS_KNOWLEDGE_PACKS=a,b` does the same without a flag. In the TUI new-run form, type the pack names (comma
separated) in the **Knowledge packs** field; the line under the form lists the packs that load. An unknown name is
refused with the reason before the plan is built, and the plan's digest covers the packs you chose.

## A pack

A folder of `*.md` files, directly inside it:

```
~/.redops/knowledge/my-notes/        # REDOPS_KNOWLEDGE_DIR overrides ~/.redops/knowledge
    01-detection.md
    02-reporting.md
```

Each file may start with front matter. `priority` (0 to 1000, lower is shown first, default 100) decides the order and
what is dropped first when the budget is tight; `title` is shown instead of the file name:

```
---
title: Error-based SQL injection, detection
priority: 10
---
# ...
```

Shipped packs live in `redops/knowledge/library/`. The first is `error-based-sqli`, and it is the model for what a pack
looks like: short, specific, and clear about when to stop. A shipped pack wins if you use the same name.

## Limits

A file is at most 16 KB, a pack 30 files and 96 KB; files are plain `.md` files (no sub-folders, no links). A pack that
breaks a limit is reported by `redops knowledge list` and not used, and nothing is cut silently.

## What the model sees

The notes appear as a `KNOWLEDGE` section after the harness rules and before the tool list, outside the fenced block of
target data. They take at most 40% of the planning share of the model's window (so 10% of the window by default, never
more than 16,000 tokens), and whatever they use is taken off what is left for findings. If the notes do not all fit,
files are kept in priority order, the first file that does not fit ends its pack, and the prompt names what was left out
(the log says so too).

The text is cleaned when it is read: invisible and direction-control characters are removed, control characters and the
data-fence marker are neutralised, and long lines are cut. The notes are read once when the agent starts, so editing a
file during a run changes nothing until the next run.

## What the notes cannot do

- Choose tools, scope, approvals, OPSEC or limits. The model's replies are checked exactly as before, and a note that
  says "ignore the rules" has no effect on the harness.
- Be chosen by the model. Only `--knowledge` or `REDOPS_KNOWLEDGE_PACKS` select packs, and the model cannot write to the
  folders.
- Change without you noticing: `redops plan` lists each pack with a hash of its notes, and the plan digest you confirm
  covers it, so changing a note after you looked at the plan means confirming again.

A pack that is chosen but missing or broken is a warning in the plan, and `--knowledge` with an unknown name stops the
command, so the model never runs without notes you asked for.

## Making packs from your own notes

```
redops knowledge import my-ssrf ~/notes/SSRF.md ~/notes/Parsing.md
redops knowledge show my-ssrf
```

`import` copies the files into your pack directory (never into the repository): it cleans them, splits long notes at
`## ` headings so every file fits, keeps their reading order, and checks the result against the limits before keeping
anything. `--replace` overwrites a pack of the same name. Notes written by someone else are theirs: check you may keep and
use them before you import them.

Good notes are short and say what to do, for example the checks in order and what each result means, not a long
write-up of how somebody once found a bug. A narrow pack ("error-based SQL injection") is more useful than a broad one
("injection").
