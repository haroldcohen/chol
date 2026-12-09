#!/usr/bin/env bash
# Compare the sandbox's live network rules with this kit's (scripts/sbx-policy.sh).
# Changes nothing. Exit code: 0 in sync, 2 differences, 1 error.
set -euo pipefail
cd "$(dirname "$0")/.."

PROJECT="__PROJECT__"
SANDBOX="$PROJECT"

python3 -I scripts/check_network_rules.py policy scripts/sbx-policy.sh || exit 1
exec python3 -I scripts/sbx_state.py plan "$SANDBOX" scripts/sbx-policy.sh
