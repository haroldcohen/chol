#!/usr/bin/env bash
# Make the sandbox's live network rules match this kit's (scripts/sbx-policy.sh),
# without recreating it: shows the plan, asks for confirmation, applies, checks.
set -euo pipefail
cd "$(dirname "$0")/.."

PROJECT="__PROJECT__"
SANDBOX="$PROJECT"

python3 -I scripts/check_network_rules.py policy scripts/sbx-policy.sh || exit 1
# shellcheck source=smart-warnings.sh
source scripts/smart-warnings.sh
smart_warnings
exec python3 -I scripts/sbx_state.py apply "$SANDBOX" scripts/sbx-policy.sh
