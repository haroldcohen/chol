#!/usr/bin/env bash
# Attach to this project's sandbox. Create it first with ./scripts/sbx-create.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

PROJECT="sandman-mvp"
NAME="$PROJECT"

python3 -I scripts/check_claude_settings.py "$(pwd)" || exit 1

if ! sbx ls | grep -q "^${NAME} "; then
  echo "Sandbox '${NAME}' does not exist: run ./scripts/sbx-create.sh first." >&2
  exit 1
fi

exec sbx run --name "$NAME"
