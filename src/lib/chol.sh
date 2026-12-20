# Shared functions of the chol commands (src/libexec/chol-*). Sourced, never run.
# Needs CHOL_ROOT (set by bin/chol). Values from the config are read as
# NUL-terminated entries (render_config.py query): never evaluated.

CHOL_LIB="${CHOL_ROOT:?run through chol}/lib"
CHOL_CHECKERS="$CHOL_LIB"
CHOL_CONFIG_NAME="chol.toml"

chol_die() { echo "ERROR: $*" >&2; exit 1; }

chol_require_python() {
  python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null \
    || chol_die "python3 >= 3.11 is required (TOML support)."
}

# The project root: the closest folder holding .git, from the current folder up,
# or the current folder itself. No git command: the project's .git/config is
# writable from the sandbox (core.worktree could move the root elsewhere).
chol_project_root() {
  local dir
  dir="$(pwd -P)"
  while [[ "$dir" != "/" ]]; do
    [[ -e "${dir}/.git" ]] && { echo "$dir"; return 0; }
    dir="$(dirname "$dir")"
  done
  pwd -P
}

# Parse `--config FILE` into CHOL_CONFIG_ARG and `-a|--agent NAME` into CHOL_AGENT_ARG.
chol_parse_config_args() {
  CHOL_CONFIG_ARG=""
  CHOL_AGENT_ARG=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --config)     [[ $# -ge 2 ]] || chol_die "--config needs a file"; CHOL_CONFIG_ARG="$2"; shift 2 ;;
      --config=*)   CHOL_CONFIG_ARG="${1#--config=}"; shift ;;
      -a | --agent) [[ $# -ge 2 ]] || chol_die "$1 needs an agent name"; CHOL_AGENT_ARG="$2"; shift 2 ;;
      --agent=*)    CHOL_AGENT_ARG="${1#--agent=}"; shift ;;
      *)            chol_die "unknown argument: '$1' (usage: ${CHOL_USAGE:-chol COMMAND [--config FILE] [-a AGENT]})" ;;
    esac
  done
}

# Set CHOL_CONFIG (absolute, physical), CHOL_CONFIG_IN_PROJECT (its path relative
# to the project root, empty if outside), CHOL_PROJECT, CHOL_AGENT and CHOL_SANDBOX.
# Config: --config FILE, or chol.toml at the project root.
# The config a sandbox is built or changed from must be in the project: shared with
# the team, and protected by its Edit(./<path>) deny rule.
chol_require_config_in_project() {
  [[ -n "$CHOL_CONFIG_IN_PROJECT" ]] && return 0
  chol_die "the config must be in the project: ${CHOL_CONFIG} is outside $(chol_project_root). Copy it to $(chol_project_root)/${CHOL_CONFIG_NAME} and run without --config."
}

chol_load_config() {
  chol_require_python
  CHOL_AGENT=""   # set below: the first query reads the enabled agents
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
  CHOL_ENABLED=()
  mapfile -d '' -t entries < <(chol_query project) || true
  CHOL_PROJECT=""
  for entry in ${entries[@]+"${entries[@]}"}; do
    [[ "$entry" == name=* ]] && CHOL_PROJECT="${entry#name=}"
    [[ "$entry" == enabled=* ]] && CHOL_ENABLED+=("${entry#enabled=}")
  done
  # Checked again here: used as the sandbox name in sbx commands.
  [[ "$CHOL_PROJECT" =~ ^[a-z0-9][a-z0-9._-]*$ ]] || chol_die "cannot read a valid project name from ${CHOL_CONFIG}."
  (( ${#CHOL_ENABLED[@]} )) || chol_die "cannot read the enabled agents from ${CHOL_CONFIG}."

  # The agent: -a NAME, or the first of [project.agents] enabled. One sandbox per agent.
  chol_select_agent "${CHOL_AGENT_ARG:-${CHOL_ENABLED[0]}}"
}

# Work on one enabled agent's sandbox: sets CHOL_AGENT and CHOL_SANDBOX (<project>-<agent>,
# or the old name, see chol_legacy_sandbox). Every later query is for that agent.
chol_select_agent() {
  local entry found=0
  [[ "$1" =~ ^[a-z0-9][a-z0-9-]*$ ]] || chol_die "invalid agent name: '$1'."
  for entry in "${CHOL_ENABLED[@]}"; do [[ "$entry" == "$1" ]] && found=1; done
  [[ "$found" == 1 ]] \
    || chol_die "agent '$1' is not enabled in ${CHOL_CONFIG} ([project.agents] enabled: ${CHOL_ENABLED[*]})."
  CHOL_AGENT="$1"
  CHOL_SANDBOX="${CHOL_PROJECT}-${CHOL_AGENT}"
  chol_legacy_sandbox
}

# The command that attaches to an agent's sandbox: -a only for an agent other than the default
chol_run_command() {
  if [[ "$1" == "${CHOL_ENABLED[0]}" ]]; then echo "chol run"; else echo "chol run -a $1"; fi
}

# For commands that cover every sandbox of the project (plan, apply, destroy): no -a.
chol_refuse_agent_arg() {
  [[ -z "${CHOL_AGENT_ARG:-}" ]] \
    || chol_die "chol $1 covers every sandbox of the project: no -a (usage: ${CHOL_USAGE})."
}

# The project's sandboxes (host, sbx), into three lists:
#   CHOL_EXISTING  enabled agents whose sandbox exists
#   CHOL_MISSING   enabled agents without a sandbox (chol create makes them)
#   CHOL_ORPHANS   sandboxes of the project whose agent is not enabled any more:
#                  <project>-<agent> for an agent of the register, or the old-name
#                  <project> (Claude's) when Claude is not enabled
# Leaves CHOL_AGENT and CHOL_SANDBOX on the default agent.
chol_project_sandboxes() {
  local agent file enabled
  CHOL_EXISTING=()
  CHOL_MISSING=()
  CHOL_ORPHANS=()
  for agent in "${CHOL_ENABLED[@]}"; do
    chol_select_agent "$agent"
    if chol_sandbox_exists; then CHOL_EXISTING+=("$agent"); else CHOL_MISSING+=("$agent"); fi
  done
  enabled=" ${CHOL_ENABLED[*]} "
  for file in "${CHOL_LIB}"/agents/*.toml; do
    agent="$(basename "$file" .toml)"
    [[ "$enabled" == *" ${agent} "* ]] && continue
    chol_sbx_has "${CHOL_PROJECT}-${agent}" && CHOL_ORPHANS+=("${CHOL_PROJECT}-${agent}")
  done
  if [[ "$enabled" != *" claude "* ]] && chol_sbx_has "$CHOL_PROJECT"; then
    CHOL_ORPHANS+=("$CHOL_PROJECT")
  fi
  chol_select_agent "${CHOL_ENABLED[0]}"
}

# Blue notes on the sandboxes the config and sbx disagree on. Returns 2 if any, else 0.
chol_sandboxes_report() {
  local agent status=0
  for agent in ${CHOL_MISSING[@]+"${CHOL_MISSING[@]}"}; do
    chol_blue "Not created yet: ${CHOL_PROJECT}-${agent} (${agent} is enabled): chol create makes it."
    status=2
  done
  for agent in ${CHOL_ORPHANS[@]+"${CHOL_ORPHANS[@]}"}; do
    chol_blue "Not in the config: sandbox ${agent} (its agent is not enabled): chol destroy removes it."
    status=2
  done
  return "$status"
}

# Blue text on a terminal (stdout), plain otherwise
chol_blue() {
  if [[ -t 1 ]]; then printf '\033[1;34m%s\033[0m\n' "$*"; else printf '%s\n' "$*"; fi
}

# Is there a sandbox with this exact name? (sbx ls, first column)
chol_sbx_has() {
  sbx ls | awk -v name="$1" '$1 == name { found = 1 } END { exit !found }'
}

# Sandboxes made before one sandbox per agent are named after the project alone, and
# always run Claude. Keep using such a sandbox (with a notice) until it is recreated.
# Only on the host (sbx), only when the new name is not taken.
chol_legacy_sandbox() {
  [[ "$CHOL_AGENT" == "claude" ]] || return 0
  command -v sbx >/dev/null || return 0
  chol_sbx_has "$CHOL_SANDBOX" && return 0
  chol_sbx_has "$CHOL_PROJECT" || return 0
  CHOL_SANDBOX="$CHOL_PROJECT"
  [[ -z "${CHOL_LEGACY_NOTED:-}" ]] || return 0
  CHOL_LEGACY_NOTED=1
  echo "NOTE: sandbox '${CHOL_PROJECT}' has the old name: recreate it (chol destroy, then chol create) to name it '${CHOL_PROJECT}-claude'." >&2
}

# Print one value list of the merged, checked config (NUL-terminated entries), for the
# sandbox's agent (CHOL_AGENT, once chol_load_config set it): only its rules are added.
chol_query() {
  python3 -I "${CHOL_LIB}/render_config.py" query ${CHOL_AGENT:+--agent "$CHOL_AGENT"} "$1" "$CHOL_CONFIG" \
    ${CHOL_CONFIG_IN_PROJECT:+"$CHOL_CONFIG_IN_PROJECT"}
}

# Write one query to a new temporary file and print its path. The caller removes it.
chol_query_file() {
  local file
  file="$(mktemp "${TMPDIR:-/tmp}/chol-$1.XXXXXX")"
  if ! chol_query "$1" > "$file"; then
    rm -f "$file"
    chol_die "invalid config: ${CHOL_CONFIG}"
  fi
  echo "$file"
}

# Write the config's network rules to a new temporary file, checked, and print its path.
# The caller removes it.
chol_network_rules_file() {
  local file
  file="$(chol_query_file network-rules)" || exit 1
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

# Check the project's .claude/settings.json against the config's required and forbidden settings.
chol_check_settings() {
  local required forbidden status=0
  required="$(chol_query_file claude-required)" || exit 1
  forbidden="$(chol_query_file claude-forbidden)" || { rm -f "$required"; exit 1; }
  python3 -I "${CHOL_CHECKERS}/check_claude_settings.py" "$(chol_project_root)" \
    --required "$required" --forbidden "$forbidden" || status=$?
  rm -f "$required" "$forbidden"
  return "$status"
}

# Read one "key=value" entry of the project query into a variable: chol_project_value KEY VAR
chol_project_value() {
  local entries entry
  mapfile -d '' -t entries < <(chol_query project) || true
  printf -v "$2" '%s' ""
  for entry in ${entries[@]+"${entries[@]}"}; do
    [[ "$entry" == "$1="* ]] && printf -v "$2" '%s' "${entry#"$1"=}"
  done
  return 0
}

chol_require_sbx() {
  command -v sbx >/dev/null || chol_die "sbx not found: run chol on the host."
}

chol_sandbox_exists() {
  chol_sbx_has "$CHOL_SANDBOX"
}

# --- Build record: what chol create fixed in the sandbox ---------------------------
# Kept on the host, outside the project (the agent can't change it). chol plan, apply
# and run compare it with the config: tools, version control, git identity, kit
# templates and the .sbx/<project>/env file need a recreate, not chol apply.

# One record per sandbox (<project>-<agent>; an old-name sandbox keeps <project>).
chol_build_record() {
  echo "${XDG_DATA_HOME:-$HOME/.local/share}/chol/builds/${CHOL_SANDBOX}.state"
}

# Print the current build entries (NUL-terminated): the build query, plus the env file.
chol_build_entries() {
  local env_file digest
  chol_query build || return 1
  env_file="$(chol_project_root)/.sbx/${CHOL_PROJECT}/env"
  if [[ -f "$env_file" ]]; then
    digest="$(python3 -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest()[:16])' "$env_file")" \
      || return 1
    printf 'env file: sha256:%s\0' "$digest"
  else
    printf 'env file: none\0'
  fi
}

# Record the current build entries (chol create, once the sandbox is ready).
chol_build_save() {
  local record tmp
  record="$(chol_build_record)"
  mkdir -p "$(dirname "$record")"
  chmod 700 "$(dirname "$record")"
  tmp="$(mktemp "${record}.XXXXXX")"
  chol_build_entries > "$tmp" || { rm -f "$tmp"; return 1; }
  chmod 600 "$tmp"
  mv "$tmp" "$record"
}

chol_build_forget() {
  rm -f "$(chol_build_record)"
}

# Compare the recorded build with the config's. Prints the differences
# ("- recorded", "+ config"). Returns 0 same, 2 different, 3 no record, 1 error.
chol_build_drift() {
  local record entry
  local -a recorded current
  local -A in_recorded=() in_current=()
  record="$(chol_build_record)"
  [[ -f "$record" ]] || return 3
  mapfile -d '' -t recorded < "$record"
  mapfile -d '' -t current < <(chol_build_entries) || true
  (( ${#current[@]} )) || return 1
  for entry in ${recorded[@]+"${recorded[@]}"}; do in_recorded["$entry"]=1; done
  for entry in "${current[@]}"; do in_current["$entry"]=1; done
  local status=0
  for entry in ${recorded[@]+"${recorded[@]}"}; do
    [[ -n "${in_current["$entry"]+x}" ]] || { echo "- ${entry}"; status=2; }
  done
  for entry in "${current[@]}"; do
    [[ -n "${in_recorded["$entry"]+x}" ]] || { echo "+ ${entry}"; status=2; }
  done
  return "$status"
}

# Report the build drift for plan and apply (stdout). Returns 2 if a recreate is needed.
chol_build_report() {
  local diff status=0
  diff="$(chol_build_drift)" || status=$?
  case "$status" in
    0) echo "Build in sync: tools, version control and kit match the config." ;;
    2) echo "Recreate needed (chol destroy, then chol create): the sandbox was built from another config."
       echo "$diff"
       echo "chol apply changes network rules only." ;;
    3) echo "Build not recorded: sandbox '${CHOL_SANDBOX}' was created before chol tracked it."
       echo "Recreate it (chol destroy, then chol create) to detect tool and kit changes."
       status=0 ;;
    *) echo "Could not compare the sandbox's build with the config." >&2; status=1 ;;
  esac
  return "$status"
}

# --- Skills ([smart.agents.skills]): the project's .claude/skills/, on the host ----------

# Print the skills to install or update (downloads them) and write them to the plan file
# $1 (install_skills.py plan). Returns 0 in sync, 2 differences, 1 error.
chol_skills_plan() {
  local skills status=0
  skills="$(chol_query_file skills)" || return 1
  python3 -I "${CHOL_LIB}/install_skills.py" plan "$(chol_project_root)" "$skills" "$1" || status=$?
  rm -f "$skills"
  return "$status"
}

# Install the skills of the plan file $1, at the commits the plan resolved.
chol_skills_apply() {
  python3 -I "${CHOL_LIB}/install_skills.py" apply "$(chol_project_root)" "$1"
}

# Red warning (stderr) for the skills of the plan file $1 that the config does not pin to
# a commit (entries ending in "|latest"). Returns 0 if there are any, 1 if none.
chol_skills_unpinned_warning() {
  local entries entry name repo path commit red="" reset=""
  local -a unpinned=()
  mapfile -d '' -t entries < "$1"
  for entry in ${entries[@]+"${entries[@]}"}; do
    [[ "$entry" == *"|latest" ]] || continue
    IFS='|' read -r name repo path commit _ <<<"$entry"
    unpinned+=("${name}: ${repo}${path:+ ${path}}, latest commit ${commit:0:12}")
  done
  (( ${#unpinned[@]} )) || return 1
  [[ -t 2 ]] && { red=$'\033[1;31m'; reset=$'\033[0m'; }
  {
    printf '%s' "$red"
    echo "WARNING: these skills are NOT pinned to a commit: they install whatever their repository holds today."
    for entry in "${unpinned[@]}"; do
      echo "  - ${entry}"
    done
    echo "A skill is instructions your agent follows. Unpinned, whoever controls its repository (its"
    echo "owner, or anyone who takes it over) decides what your agent is told, and the next chol apply"
    echo "or chol create can bring a new version. Read the skill before accepting, and pin it:"
    echo "commit = \"<full commit id>\" in [smart.agents.skills] of ${CHOL_CONFIG}."
    printf '%s' "$reset"
  } >&2
  return 0
}

# Ask on the terminal ($1: the question, "Apply these changes?" by default); anything but y/yes cancels.
chol_confirm() {
  local answer=""
  { printf '%s [y/N] ' "${1:-Apply these changes?}" > /dev/tty && read -r answer < /dev/tty; } 2>/dev/null \
    || { echo "No terminal to confirm on: nothing applied." >&2; return 1; }
  [[ "${answer,,}" == y || "${answer,,}" == yes ]]
}
