#!/usr/bin/env bash
# Render the sandbox templates for a project.
# Usage: ./make-sandbox.sh --config my-project.toml --output /path/to/my-project-sbx
# The config names the project and its repository (see config.example.toml), and adds
# network rules and Claude permissions on top of the base (lib/policy.base.toml).
# Output: the --output folder (created; must not exist yet), ready to copy into the project.
# Needs: python3 >= 3.11, and docker with buildx to pin tool images by digest (lib/tools.toml).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
TEMPLATE="${HERE}/template"

die() { echo "ERROR: $*" >&2; exit 1; }

# --- Arguments --------------------------------------------------------------
usage() { die "usage: $0 --config my-project.toml --output /path/to/new-folder"; }
CONFIG=""
OUTPUT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --config)   [[ $# -ge 2 ]] || usage; CONFIG="$2"; shift 2 ;;
    --config=*) CONFIG="${1#--config=}"; shift ;;
    --output)   [[ $# -ge 2 ]] || usage; OUTPUT="$2"; shift 2 ;;
    --output=*) OUTPUT="${1#--output=}"; shift ;;
    *)          usage ;;
  esac
done
[[ -n "$CONFIG" && -n "$OUTPUT" ]] || usage
[[ -f "$CONFIG" ]] || die "config file not found: $CONFIG"
CONFIG="$(cd "$(dirname "$CONFIG")" && pwd)/$(basename "$CONFIG")"

python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null \
  || die "python3 >= 3.11 is required (TOML support)."

PROJECT="$(python3 -I "${HERE}/lib/render_config.py" name "$CONFIG")" || die "cannot read the project name."

# Checked again here: used as sandbox name, file names and in sed.
[[ "$PROJECT" =~ ^[a-z0-9][a-z0-9._-]*$ ]] \
  || die "invalid project name '$PROJECT': use lowercase letters, digits, '.', '_' or '-'."

# --output names the kit folder itself: created here, so it must not exist yet,
# and its parent must. Made absolute so later steps don't depend on the cwd.
OUT_PARENT="$(dirname "$OUTPUT")"
OUT_NAME="$(basename "$OUTPUT")"
[[ "$OUT_NAME" != "." && "$OUT_NAME" != ".." && "$OUT_NAME" != "/" ]] \
  || die "invalid --output '$OUTPUT': name the new folder to create."
[[ -d "$OUT_PARENT" ]] || die "parent folder of --output not found: $OUT_PARENT"
OUT="$(cd "$OUT_PARENT" && pwd)/${OUT_NAME}"
[[ -d "$TEMPLATE" ]] || die "template directory not found: $TEMPLATE"

# --- Network values: checked before anything is generated --------------------
# Same checker the kit ships (scripts/check_network_rules.py): one source.
NETWORK_CHECK="${TEMPLATE}/kit-scripts/check_network_rules.py"
python3 -I "$NETWORK_CHECK" config "${HERE}/lib/policy.base.toml" "${HERE}/lib/tools.toml" "$CONFIG" \
  || die "unsafe network values: nothing generated."
python3 -I "$NETWORK_CHECK" register "${HERE}"/lib/smart_registers/safe_websearch/topics/*.toml "${HERE}"/lib/smart_registers/networks/*.toml \
  || die "unsafe register values: nothing generated."
[[ ! -e "$OUT" && ! -L "$OUT" ]] || die "$OUT already exists: remove it first, or choose another --output."
case "${OUT}/" in
  "${TEMPLATE}/"*) die "--output must not be inside the template folder: $TEMPLATE" ;;
esac

# --- Copy, then rename paths (deepest first so parents rename last) ---------
cp -R "$TEMPLATE" "$OUT"
# Named kit-scripts/ in the template so the agent's deny rule on scripts/ (the
# live sandbox's own scripts) doesn't also block editing the template.
mv "$OUT/kit-scripts" "$OUT/scripts"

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

# --- Config path inside the project: the agent is denied editing it ------------
# Project root = the closest folder holding .git, from the config's folder up
# (physical paths, so symlinks don't hide it). No git command: the project's
# .git/config is writable from the sandbox (core.worktree could move the root).
# Outside a git repository: no rule, with a warning.
CONFIG_IN_PROJECT=()
CONFIG_DIR_REAL="$(cd "$(dirname "$CONFIG")" && pwd -P)"
ROOT="$CONFIG_DIR_REAL"
while [[ "$ROOT" != "/" && ! -e "${ROOT}/.git" ]]; do ROOT="$(dirname "$ROOT")"; done
if [[ -e "${ROOT}/.git" ]]; then
  CONFIG_REAL="${CONFIG_DIR_REAL}/$(basename "$CONFIG")"
  CONFIG_IN_PROJECT=("${CONFIG_REAL#"${ROOT}/"}")
  echo "== Agent denied editing the config: Edit(./${CONFIG_IN_PROJECT[0]})"
else
  echo "WARNING: ${CONFIG} is not in a git repository: no rule denies the agent editing it." >&2
fi

# --- Config: network policy, Claude permissions, git identity, repository, tools
echo "== Rendering sandbox config from ${CONFIG}"
python3 -I "${HERE}/lib/render_config.py" render "${HERE}/lib/policy.base.toml" "${HERE}/lib/tools.toml" "$CONFIG" "$OUT" \
  ${CONFIG_IN_PROJECT[@]+"${CONFIG_IN_PROJECT[@]}"} \
  || { rm -rf "$OUT"; die "sandbox config rejected: output removed."; }

# Reference copy of the Claude settings, checked against the project's own
# .claude/settings.json (which you may keep instead of the generated one)
cp "$OUT/.claude/settings.json" "$OUT/.sbx/${PROJECT}/claude-settings.required.json"

chmod +x "$OUT"/scripts/*.sh

# What the kit will apply: the rendered rules, checked once more
python3 -I "$OUT/scripts/check_network_rules.py" policy "$OUT/scripts/sbx-policy.sh" \
  || { rm -rf "$OUT"; die "unsafe rendered network rules: output removed."; }

# --- Nothing left unrendered -------------------------------------------------
if grep -rn '__PROJECT__\|@POLICY:\|@KIT:\|@TOOLS:\|@SMART:\|__VCS_PROVIDER__\|__GIT_NAME__\|__GIT_EMAIL__\|__REPO_URL__\|__REPO_SLUG__' "$OUT"; then
  rm -rf "$OUT"
  die "placeholders left unrendered (listed above): output removed."
fi

# The config this kit was generated from, as is (after the placeholder check,
# which must not read it: its comments may mention placeholders)
cp "$CONFIG" "$OUT/.sbx/${PROJECT}/config.toml"

echo
echo "Generated ${OUT}:"
(cd "$OUT" && find . -type f | sort | sed 's#^\./#  #')
echo
echo "Copy its contents into the root of the '${PROJECT}' repo (hidden files included):"
echo "  cp -R \"${OUT}/.\" /path/to/${PROJECT}/"
echo "If the repo already has a .gitignore, merge it instead of overwriting."
echo "Then follow scripts/README.md."

# Protections left off by the config, last so they are not missed
# shellcheck source=/dev/null
source "$OUT/scripts/smart-warnings.sh"
smart_warnings
