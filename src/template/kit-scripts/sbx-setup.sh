#!/usr/bin/env bash
# Apply sbx host settings. Once per machine. Safe to run repeatedly.
set -euo pipefail

declare -A WANT=(
  [platform.images.useDHI]="true"
  [kit.allowedSources]='["docker.io/docker/","docker.io/sbx/"]'
  [ssh.agentForwardingEnabled]="false"
)

for key in "${!WANT[@]}"; do
  sbx settings set "$key" "${WANT[$key]}"
  echo "set $key = ${WANT[$key]}"
done

# SSH forwarding changes only reach existing sandboxes after a daemon restart
sbx daemon restart

sbx settings list --no-trunc
