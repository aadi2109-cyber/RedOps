#!/usr/bin/env bash
# Regenerate constraints.txt from a clean virtualenv. Run from the repo root.
set -euo pipefail
tmp="$(mktemp -d)"
python -m venv "$tmp/venv"
"$tmp/venv/bin/pip" install -q -e ".[dev]"
{
  echo "# Pinned versions the test suite and CI are verified against."
  echo "# Use as: pip install -c constraints.txt -e \".[dev]\"  (regenerate with scripts/update_constraints.sh)"
  "$tmp/venv/bin/pip" freeze --exclude-editable | sort -f
} > constraints.txt
rm -rf "$tmp"
