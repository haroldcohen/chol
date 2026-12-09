#!/usr/bin/env bash
# Attach to this project's sandbox. Create it first with ./scripts/sbx-create.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

PROJECT="__PROJECT__"
NAME="$PROJECT"

python3 -I scripts/check_claude_settings.py "$(pwd)" || exit 1
python3 -I scripts/check_network_rules.py policy scripts/sbx-policy.sh || exit 1
# shellcheck source=smart-warnings.sh
source scripts/smart-warnings.sh
smart_warnings

if ! sbx ls | grep -q "^${NAME} "; then
  echo "Sandbox '${NAME}' does not exist: run ./scripts/sbx-create.sh first." >&2
  exit 1
fi

exec sbx run --name "$NAME"
