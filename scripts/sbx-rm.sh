#!/usr/bin/env bash
# Back up Claude's memory and history from the sandbox, then remove the sandbox.
# sbx-create.sh restores the latest backup into the next sandbox.
#
# Host safety: the backup is packed INSIDE the sandbox and copied out as a single
# tarball. The host never extracts it; only a sandbox does. Credentials and the
# shared skills store are excluded. Backups live outside the project (never committed).
set -euo pipefail

PROJECT="sandman-mvp"
SANDBOX="$PROJECT"
BACKUP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/sbx-memory/${PROJECT}"
TMP_IN_SANDBOX="/tmp/claude-memory.tgz"

die() { echo "ERROR: $*" >&2; exit 1; }

sbx ls | grep -q "^${SANDBOX} " || die "sandbox '${SANDBOX}' does not exist."

echo "== Backing up ~/.claude from '${SANDBOX}'"
sbx exec "$SANDBOX" -- sh -c "
  [ -d \"\$HOME/.claude\" ] || { echo 'no ~/.claude in the sandbox' >&2; exit 1; }
  tar -czf '${TMP_IN_SANDBOX}' \
    --exclude='.claude/.credentials.json' \
    --exclude='.claude/skills' \
    -C \"\$HOME\" .claude
" || die "backup failed inside the sandbox: nothing removed."

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"
backup="${BACKUP_DIR}/claude-$(date +%Y%m%d-%H%M%S).tgz"
sbx cp "${SANDBOX}:${TMP_IN_SANDBOX}" "$backup" || die "could not copy the backup out: nothing removed."
[[ -s "$backup" ]] || { rm -f "$backup"; die "backup is empty: nothing removed."; }
chmod 600 "$backup"
echo "   saved ${backup}"

echo "== Removing sandbox '${SANDBOX}'"
sbx rm "$SANDBOX"
