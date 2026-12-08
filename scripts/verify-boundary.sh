#!/usr/bin/env bash
# Check the sandbox boundary from the host, without asking the agent.
set -uo pipefail
cd "$(dirname "$0")/.."

PROJECT="sandman-mvp"
SANDBOX="$PROJECT"
VCS_PROVIDER='github'   # "github" or "none"
AGENT_EMAIL='claude-sandman-mvp@harold-cohen.com'
PROJECT_DIR="$(pwd)"
CANARY="$(mktemp /tmp/sbx-canary-XXXXXX)"

ok()   { echo "  OK    $*"; }
fail() { echo "  FAIL  $*"; FAILED=1; }
FAILED=0

echo "== 1. Separate kernel =="
[[ "$(uname -r)" != "$(sbx exec "$SANDBOX" -- uname -r)" ]] \
  && ok "sandbox kernel differs from host" || fail "same kernel as host"

echo "== 2. Host mounts =="
sbx exec "$SANDBOX" -- findmnt -t virtiofs

echo "== 3. Canary outside the project is invisible =="
echo canary > "$CANARY"
sbx exec "$SANDBOX" -- cat "$CANARY" >/dev/null 2>&1 \
  && fail "sandbox can read $CANARY" || ok "canary not visible"
rm -f "$CANARY"

echo "== 4. Project is writable =="
sbx exec "$SANDBOX" -- touch "$PROJECT_DIR/.sbx-write-test" \
  && [[ -e "$PROJECT_DIR/.sbx-write-test" ]] && ok "write reaches host" || fail "write failed"
rm -f "$PROJECT_DIR/.sbx-write-test"

echo "== 5. Symlinks escaping the project =="
escaping=""
while IFS= read -r -d '' link; do
  target="$(readlink -f "$link")"
  [[ "$target" == "$PROJECT_DIR"/* ]] || escaping+="$link -> $target"$'\n'
done < <(find "$PROJECT_DIR" -path "$PROJECT_DIR/.venv" -prune -o -type l -print0)
[[ -z "$escaping" ]] && ok "no escaping symlink" || fail "symlink(s) pointing outside the project:"$'\n'"$escaping"

echo "== 6. SSH keys usable from the sandbox =="
keys="$(sbx exec "$SANDBOX" -- ssh-add -l 2>/dev/null || true)"
[[ -z "$keys" || "$keys" == *"no identities"* ]] && ok "no SSH keys forwarded" || fail "SSH keys visible: $keys"

if [[ "$VCS_PROVIDER" == "github" ]]; then
echo "== 7. GitHub token is a placeholder =="
token_report="$(sbx exec "$SANDBOX" -- sh -c '
case "$GH_TOKEN" in
  "")                echo "  FAIL  GH_TOKEN empty: secret not attached" ;;
  *sbxproxymanaged*) echo "  OK    proxy placeholder" ;;
  github_pat_*)      echo "  FAIL  real token inside the VM: revoke it" ;;
  *)                 echo "  INFO  unknown value (length ${#GH_TOKEN})" ;;
esac' 2>&1)"
echo "$token_report"
[[ "$token_report" == *FAIL* || -z "$token_report" ]] && FAILED=1

echo "== 8. Git identity stays in the sandbox =="
[[ "$(sbx exec "$SANDBOX" -- git config --global user.email 2>/dev/null)" == "$AGENT_EMAIL" ]] \
  && ok "agent identity set in the sandbox" || fail "agent identity missing in the sandbox"
git config --show-origin --get-all user.email 2>/dev/null | grep -qF "$AGENT_EMAIL" \
  && fail "agent identity found in host git config" || ok "host git config clean"
else
echo "== 7-8. Skipped: no version control (provider \"none\") =="
fi

echo "== 9. Shared skills store is read-only =="
sbx exec "$SANDBOX" -- sh -c 'touch "$HOME/.claude/skills/.sbx-write-test" 2>/dev/null' \
  && { sbx exec "$SANDBOX" -- sh -c 'rm -f "$HOME/.claude/skills/.sbx-write-test"'; fail "skills store is writable"; } \
  || ok "skills store not writable"

exit "$FAILED"
