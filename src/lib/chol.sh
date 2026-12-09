# Shared functions of the chol commands (src/libexec/chol-*). Sourced, never run.
# Needs CHOL_ROOT (set by bin/chol). Values from the config are read as
# NUL-terminated entries (render_config.py query): never evaluated.

CHOL_LIB="${CHOL_ROOT:?run through chol}/lib"
CHOL_CHECKERS="${CHOL_ROOT}/template/kit-scripts"
CHOL_CONFIG_NAME="chol.toml"

chol_die() { echo "ERROR: $*" >&2; exit 1; }

chol_require_python() {
  python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null \
    || chol_die "python3 >= 3.11 is required (TOML support)."
}

# The project root: the git repository of the current folder, or the folder itself.
chol_project_root() {
  local root
  if root="$(git rev-parse --show-toplevel 2>/dev/null)"; then
    (cd "$root" && pwd -P)
  else
    pwd -P
  fi
}

# Parse `--config FILE` (the only option for now) into CHOL_CONFIG_ARG.
chol_parse_config_args() {
  CHOL_CONFIG_ARG=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --config)   [[ $# -ge 2 ]] || chol_die "--config needs a file"; CHOL_CONFIG_ARG="$2"; shift 2 ;;
      --config=*) CHOL_CONFIG_ARG="${1#--config=}"; shift ;;
      *)          chol_die "unknown argument: '$1' (usage: ${CHOL_USAGE:-chol COMMAND [--config FILE]})" ;;
    esac
  done
}

# Set CHOL_CONFIG (absolute, physical), CHOL_CONFIG_IN_PROJECT (its path relative
# to the project root, empty if outside), CHOL_PROJECT and CHOL_SANDBOX.
# Config: --config FILE, or chol.toml at the project root.
chol_load_config() {
  chol_require_python
  local root config dir
  root="$(chol_project_root)"
  config="${CHOL_CONFIG_ARG:-${root}/${CHOL_CONFIG_NAME}}"
  [[ -f "$config" ]] || chol_die "config not found: ${config} (use --config FILE)"
  dir="$(cd "$(dirname "$config")" && pwd -P)"
  CHOL_CONFIG="${dir}/$(basename "$config")"
  case "$CHOL_CONFIG" in
    "${root}/"*) CHOL_CONFIG_IN_PROJECT="${CHOL_CONFIG#"${root}/"}" ;;
    *)           CHOL_CONFIG_IN_PROJECT="" ;;
  esac

  local entries entry
  mapfile -d '' -t entries < <(chol_query project) || true
  CHOL_PROJECT=""
  for entry in ${entries[@]+"${entries[@]}"}; do
    [[ "$entry" == name=* ]] && CHOL_PROJECT="${entry#name=}"
  done
  # Checked again here: used as the sandbox name in sbx commands.
  [[ "$CHOL_PROJECT" =~ ^[a-z0-9][a-z0-9._-]*$ ]] || chol_die "cannot read a valid project name from ${CHOL_CONFIG}."
  CHOL_SANDBOX="$CHOL_PROJECT"
}

# Print one value list of the merged, checked config (NUL-terminated entries).
chol_query() {
  python3 -I "${CHOL_LIB}/render_config.py" query "$1" "$CHOL_CONFIG" \
    ${CHOL_CONFIG_IN_PROJECT:+"$CHOL_CONFIG_IN_PROJECT"}
}

# Write the config's network rules to a new temporary file, checked, and print its path.
# The caller removes it.
chol_network_rules_file() {
  local file
  file="$(mktemp "${TMPDIR:-/tmp}/chol-rules.XXXXXX")"
  if ! chol_query network-rules > "$file"; then
    rm -f "$file"
    chol_die "invalid config: ${CHOL_CONFIG}"
  fi
  if ! python3 -I "${CHOL_CHECKERS}/check_network_rules.py" rules "$file" >&2; then
    rm -f "$file"
    chol_die "unsafe network rules in ${CHOL_CONFIG}: nothing done."
  fi
  echo "$file"
}

# Red warning: the smart.networks keys the config leaves out.
chol_smart_warnings() {
  local entries entry red="" reset=""
  mapfile -d '' -t entries < <(chol_query networks-not-denied) || true
  (( ${#entries[@]} )) || return 0
  [[ -t 2 ]] && { red=$'\033[1;31m'; reset=$'\033[0m'; }
  {
    printf '%s' "$red"
    echo "WARNING: smart.networks: these hosts and IP ranges are NOT denied:"
    for entry in "${entries[@]}"; do
      echo "  - ${entry%%|*}: ${entry#*|}"
    done
    echo "Deny them in [smart.networks] of ${CHOL_CONFIG} (key = \"deny\")."
    printf '%s' "$reset"
  } >&2
}
