#!/usr/bin/env bash
# Create and configure this project's sandbox. Run once, from the host.
# Usage: ./scripts/sbx-create.sh [claude|codex]
#
# Host safety: no git command writes anything on the host (remote and identity
# untouched). Git config is written inside the sandbox through `sbx exec`.
# If anything fails, the sandbox is removed.
set -euo pipefail
cd "$(dirname "$0")/.."

PROJECT="__PROJECT__"
SANDBOX="$PROJECT"
AGENT="${1:-claude}"
PROJECT_DIR="$(pwd)"
SCRIPTS="${PROJECT_DIR}/scripts"
VCS_PROVIDER=__VCS_PROVIDER__   # "github" or "none"
REPO_URL=__REPO_URL__
REPO_SLUG=__REPO_SLUG__
GIT_NAME=__GIT_NAME__
GIT_EMAIL=__GIT_EMAIL__

die() { echo "ERROR: $*" >&2; exit 1; }

# --- Preconditions --------------------------------------------------------
if [[ "$VCS_PROVIDER" == "github" ]]; then
  [[ -f "$PROJECT_DIR/.git/config" ]] || die "${PROJECT_DIR} is not a git repository."

  # origin must be the configured repository. Read as a plain file: no git
  # command runs inside the repo (a planted core.fsmonitor could not fire).
  repo_slug() {
    local url="${1,,}"
    url="${url#git@github.com:}"; url="${url#ssh://git@github.com/}"; url="${url#https://github.com/}"
    url="${url%/}"; echo "${url%.git}"
  }
  origin_url="$(git config --file "$PROJECT_DIR/.git/config" --get remote.origin.url || true)"
  [[ -n "$origin_url" ]] || die "no 'origin' remote. Add it with: git remote add origin ${REPO_URL}"
  [[ "$(repo_slug "$origin_url")" == "$(repo_slug "$REPO_URL")" ]] \
    || die "origin is '${origin_url}', but the sandbox config says ${REPO_URL}."
fi

if sbx ls | grep -q "^${SANDBOX} "; then
  die "sandbox '${SANDBOX}' already exists. Attach with ./scripts/agent.sh, or 'sbx rm ${SANDBOX}' to recreate it."
fi

python3 -I "${SCRIPTS}/check_claude_settings.py" "$PROJECT_DIR" || die "fix .claude/settings.json first."
python3 -I "${SCRIPTS}/check_network_rules.py" policy "${SCRIPTS}/sbx-policy.sh" || die "fix scripts/sbx-policy.sh first."
# shellcheck source=smart-warnings.sh
source "${SCRIPTS}/smart-warnings.sh"
smart_warnings

# Optional sandbox environment variables (KEY=value per line, no secrets)
ENV_FILE="./.sbx/${PROJECT}/env"
ENV_ARGS=()
[[ -f "$ENV_FILE" ]] && ENV_ARGS=(--env-file "$ENV_FILE")

# --- Remove the sandbox (and its scoped secret) if anything below fails ------------
CREATED=0
DONE=0
cleanup() {
  if [[ "$CREATED" == 1 && "$DONE" == 0 ]]; then
    # sbx rm also deletes the sandbox's scoped secrets (asks for confirmation)
    echo "Setup failed: removing sandbox '${SANDBOX}'." >&2
    sbx rm "$SANDBOX" || echo "Not removed: run 'sbx rm ${SANDBOX}' before retrying." >&2
  fi
}
trap cleanup EXIT

# --- 1. Create the sandbox (no attach) ------------------------------------
echo "== Creating sandbox '${SANDBOX}' (${AGENT})"
CREATED=1
sbx create --name "$SANDBOX" "$AGENT" "$PROJECT_DIR" --kit "./.sbx/${PROJECT}" ${ENV_ARGS[@]+"${ENV_ARGS[@]}"}

if [[ "$VCS_PROVIDER" == "github" ]]; then
  # --- 2. GitHub token, scoped to this sandbox only ------------------------
  echo "== GitHub token"
  echo "Paste a fine-grained token scoped to ${REPO_SLUG} only (input is hidden):"
  sbx secret set github --sandbox "$SANDBOX"

  # --- 3. Git identity and HTTPS rewrite, inside the sandbox only -----------
  echo "== Git config (inside the sandbox)"
  sbx exec "$SANDBOX" -- git config --global user.name "$GIT_NAME"
  sbx exec "$SANDBOX" -- git config --global user.email "$GIT_EMAIL"
  # The host keeps its SSH remote; inside the sandbox, SSH GitHub URLs are
  # rewritten to HTTPS so the proxy can inject the token.
  sbx exec "$SANDBOX" -- git config --global url."https://github.com/".insteadOf "git@github.com:"
else
  echo "== No version control (provider \"none\"): no token, no git config"
fi

# --- 4. Restore Claude's memory from the latest backup (if any) ------------
# Extracted inside the sandbox only; the host never unpacks it.
BACKUP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/sbx-memory/${PROJECT}"
latest="$(ls -1 "$BACKUP_DIR"/claude-*.tgz 2>/dev/null | sort | tail -n 1 || true)"
if [[ -n "$latest" ]]; then
  echo "== Restoring memory from ${latest}"
  sbx cp "$latest" "${SANDBOX}:/tmp/claude-memory.tgz"
  sbx exec "$SANDBOX" -- sh -c \
    'tar -xzf /tmp/claude-memory.tgz -C "$HOME" --no-same-owner && rm -f /tmp/claude-memory.tgz'
else
  echo "== No memory backup to restore"
fi

# --- 5. Network rules -------------------------------------------------------
echo "== Network rules"
"${SCRIPTS}/sbx-policy.sh"

# --- Tools installed inside the sandbox (lib/tools.toml), after the network rules
# @TOOLS:INSTALL@

# --- 6. Verify --------------------------------------------------------------
echo "== Verify"
"${SCRIPTS}/verify-boundary.sh" || die "boundary checks failed."

DONE=1
echo
echo "Sandbox '${SANDBOX}' is ready. Attach with: ./scripts/agent.sh"
