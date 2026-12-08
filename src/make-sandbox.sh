#!/usr/bin/env bash
# Render the sandbox templates for a project.
# Usage: ./make-sandbox.sh --config my-project.toml
# The config names the project and its repository (see config.example.toml), and adds
# network rules and Claude permissions on top of the base (lib/policy.base.toml).
# Output: <project>-sbx/ next to this script, ready to copy into the project.
# Needs: python3 >= 3.11, and docker with buildx to pin tool images by digest (lib/tools.toml).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
TEMPLATE="${HERE}/template"

die() { echo "ERROR: $*" >&2; exit 1; }

# --- Arguments --------------------------------------------------------------
usage() { die "usage: $0 --config my-project.toml (the project name now comes from the config)"; }
CONFIG=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --config)   [[ $# -ge 2 ]] || usage; CONFIG="$2"; shift 2 ;;
    --config=*) CONFIG="${1#--config=}"; shift ;;
    *)          usage ;;
  esac
done
[[ -n "$CONFIG" ]] || usage
[[ -f "$CONFIG" ]] || die "config file not found: $CONFIG"
CONFIG="$(cd "$(dirname "$CONFIG")" && pwd)/$(basename "$CONFIG")"

python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null \
  || die "python3 >= 3.11 is required (TOML support)."

PROJECT="$(python3 -I "${HERE}/lib/render_config.py" name "$CONFIG")" || die "cannot read the project name."

# Checked again here: used as sandbox name, file names and in sed.
[[ "$PROJECT" =~ ^[a-z0-9][a-z0-9._-]*$ ]] \
  || die "invalid project name '$PROJECT': use lowercase letters, digits, '.', '_' or '-'."

OUT="${HERE}/${PROJECT}-sbx"
[[ -d "$TEMPLATE" ]] || die "template directory not found: $TEMPLATE"
[[ ! -e "$OUT" ]]    || die "$OUT already exists: remove it first."

# --- Copy, then rename paths (deepest first so parents rename last) ---------
cp -R "$TEMPLATE" "$OUT"

find "$OUT" -depth -name '*__PROJECT__*' | while IFS= read -r path; do
  dir="$(dirname "$path")"
  base="$(basename "$path")"
  mv "$path" "${dir}/${base//__PROJECT__/$PROJECT}"
done

# --- Substitute placeholders in file contents --------------------------------
find "$OUT" -type f | while IFS= read -r file; do
  sed -e "s/__PROJECT__/${PROJECT}/g" \
      "$file" > "${file}.tmp"
  mv "${file}.tmp" "$file"
done

# --- Config: network policy, Claude permissions, git identity, repository, tools
echo "== Rendering sandbox config from ${CONFIG}"
python3 -I "${HERE}/lib/render_config.py" render "${HERE}/lib/policy.base.toml" "${HERE}/lib/tools.toml" "$CONFIG" "$OUT" \
  || { rm -rf "$OUT"; die "sandbox config rejected: output removed."; }

# Reference copy of the Claude settings, checked against the project's own
# .claude/settings.json (which you may keep instead of the generated one)
cp "$OUT/.claude/settings.json" "$OUT/.sbx/${PROJECT}/claude-settings.required.json"

chmod +x "$OUT"/scripts/*.sh

# --- Nothing left unrendered -------------------------------------------------
if grep -rn '__PROJECT__\|@POLICY:\|@KIT:\|@TOOLS:\|__VCS_PROVIDER__\|__GIT_NAME__\|__GIT_EMAIL__\|__REPO_URL__\|__REPO_SLUG__' "$OUT"; then
  rm -rf "$OUT"
  die "placeholders left unrendered (listed above): output removed."
fi

echo
echo "Generated ${OUT}:"
(cd "$OUT" && find . -type f | sort | sed 's#^\./#  #')
echo
echo "Copy its contents into the root of the '${PROJECT}' repo (hidden files included):"
echo "  cp -R \"${OUT}/.\" /path/to/${PROJECT}/"
echo "If the repo already has a .gitignore, merge it instead of overwriting."
echo "Then follow scripts/README.md."
