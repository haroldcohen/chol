# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Chol (formerly Sandman) is a CLI, `chol`, that creates and manages a locked-down Docker Sandbox (`sbx`) for running Claude Code on a single project: a microVM with default-deny networking, one read-write mount (the project), and credentials kept on the host. One config file, `chol.toml` at the project root, drives it.

This repo is the beta/MVP. Features will be added gradually, and the code will move step by step toward a cleaner version (a PyPI package later). Expect rough edges.

## Git workflow

Trunk-based: small changes, pushed often. While the project is an MVP without tests, `develop` is the trunk and `main` only receives releases: never commit directly to `main`. Once the project is clean, `main` will become the trunk, with releases cut from it.

## Commands

There is no build, test suite or linter config. `chol` is bash (`src/bin`, `src/libexec`, `src/lib/chol.sh`) plus standard-library Python scripts (Python 3.11+, `tomllib`) in `src/lib/`.

```bash
./install.sh                         # links ~/.local/bin/chol (or $CHOL_BIN_DIR/chol) to src/bin/chol

src/bin/chol check network config|register|rules FILE...  # check_network_rules.py
src/bin/chol check settings [--config FILE]   # .claude/settings.json (+ settings.local.json): required present, forbidden absent
src/bin/chol settings [--config FILE]         # prints the .claude/settings.json to use (required + recommended)
src/bin/chol setup                            # sbx host settings, once per machine (restarts the sbx daemon), host only
src/bin/chol create [--config FILE]  # kit, sandbox, token, git, memory, rules, tools, verify; host only
src/bin/chol plan  [--config FILE]   # live network rules vs the config's (sbx_state.py plan --rules), and the build record vs the config, host only
src/bin/chol apply [--config FILE]   # shows the plan, confirms, applies, checks again, reports build drift (exit 2), host only
src/bin/chol run   [--config FILE]   # checks settings and rules, warns on rule or build drift, attaches (sbx run), host only
src/bin/chol verify [--config FILE]  # boundary checks from the host, host only
src/bin/chol log   [--config FILE]   # recent network requests, allowed or blocked (sbx policy log), host only
src/bin/chol policy [--config FILE]  # active network rules (sbx policy ls --wide, in less -S on a terminal), host only
src/bin/chol import [--config FILE] [--sessions] [--force]  # packs the host's ~/.claude/projects/<folder>/memory (+ transcripts) as a backup chol create restores, host only
src/bin/chol destroy [--config FILE] # backs up ~/.claude to ~/.local/share/sbx-memory/<project>/, removes the sandbox, host only
src/bin/chol version                 # src/VERSION

# Validate a config and print its project name (no network, safe inside the sandbox)
python3 -I src/lib/render_config.py name chol.toml

# Query one value list of the merged, checked config (NUL-terminated entries, read with
# mapfile -d ''): project, allow-hosts, deny-hosts, http-rules, network-rules, tools, build,
# networks-not-denied, env, or claude-settings / claude-required / claude-forbidden (JSON).
python3 -I src/lib/render_config.py query network-rules CONFIG.toml [CONFIG_PATH_IN_PROJECT]

# Check network values (hosts, IP ranges, URLs, HTTP paths) of configs and registers
python3 -I src/lib/check_network_rules.py config src/lib/policy.base.toml src/lib/tools.toml chol.toml
python3 -I src/lib/check_network_rules.py register src/lib/agents/*.toml src/lib/smart_registers/safe_websearch/topics/*.toml src/lib/smart_registers/networks/*.toml src/lib/smart_registers/dev_kits/*.toml
```

`chol create` needs `docker buildx` and access to the tool image registries (`ghcr.io`, Docker Hub) to pin images by digest. `ghcr.io` is blocked inside this project's sandbox, and the `sbx` commands only exist on the host: test them with a fake `sbx` on `PATH`.

Always run Python with `-I`, as the scripts do.

## Architecture

**Layout** (`CHOL_ROOT` = `src/`): `bin/chol` is a dispatcher that runs `libexec/chol-<command>` (plain lowercase names only) with `CHOL_ROOT` set. Shared bash functions are in `lib/chol.sh`. Python and data are in `lib/` (`render_config.py`, `check_network_rules.py`, `check_claude_settings.py`, `sbx_state.py`, `policy.base.toml`, `tools.toml`, `agents/`, `smart_registers/`). Files `chol` generates from live in `share/` (`claude-settings.toml`, the Claude settings Chol requires, recommends or forbids; `kit/kit.yaml` and `kit/context.md`, with `__PROJECT__`, the `# @KIT:BUILD@`, `# @KIT:LIFECYCLE@` and `<!-- @KIT:DEV-KITS@ -->` markers; `kit/mounts.py`, the dev-kit mount hook).

**Config at run time.** Every command finds the project root (the closest folder holding `.git`, found without running git: the project's `.git/config` is writable from the sandbox), reads `--config FILE` or `chol.toml` there, and gets its values through `render_config.py query` (NUL-terminated entries, never evaluated). `render_config.py` merges three inputs: the base (`lib/policy.base.toml` plus the required settings of `share/claude-settings.toml`), the tool catalog (`lib/tools.toml`) and the project config, and runs every check below on each query. Values that reach a shell command are passed as arguments, never as code.

**Network rules.** `chol plan`/`apply`/`run`/`create` write `query network-rules` to a temporary rules file (`decision|host` and `decision|host|METHOD|path`), check it with `check_network_rules.py rules`, then pass it to `sbx_state.py --rules`, which refuses an empty or truncated one.

**Network value checks** (`lib/check_network_rules.py`): standard library, Python 3.10+ (`config` and `register` need 3.11+). It looks for injection and spoofing in hosts, IP ranges, URLs and HTTP paths (homoglyphs, invisible characters, shell metacharacters, IP obfuscation, traversal, multiple encodings). The CI workflow `.github/workflows/security.yml` runs it on the register topic files a push or PR changes (the whole register when the checker changes). Other scripts can import it and call `check_values()`.

**Smart options** (`[smart]` in a config): higher-level settings expanded into ordinary rules by `render_config.py`. `[smart.safe-websearch] topics` picks sites from the register `src/lib/smart_registers/safe_websearch/topics/` (one file per top-level topic, named after it; nested topic tables, `cybersecurity::ai` = `[cybersecurity.ai]`, a topic includes its subtopics). Each URL becomes GET and HEAD allow rules on `host:443`, limited to its path and below if it has one. Register URLs are https only, with no port, userinfo, query string or fragment; `aliases` are other host names of the same site only (www, an old name that redirects), listed explicitly, never added automatically; a different service (CDN, package files, API) is its own URL entry. The generated rules do not restrict query strings: sbx `--query` only matches named parameters (`name=value`), with no documented "any query" match, so a request with a query string is still allowed. Accepted because the rules are GET/HEAD only, on legitimate sites an attacker does not control. `[smart.safe-websearch] bundles` picks named sets of topics from `src/lib/smart_registers/safe_websearch/bundles/` (one file per bundle, `[bundles.<name>]` with `description` and `includes`, topics only); every included topic must exist in the register. Unknown topics or bundles, a broken bundle file, and sites denied by a deny rule fail the config.

`[smart.networks]` denies groups of hosts and IP ranges by key (`tunnels = "deny"`; `"deny"` is the only value). The groups live in `src/lib/smart_registers/networks/`, one file per key (`[networks.<key>]` with `description`, `hosts`, `ips`): hosts go to the host deny rules, IP ranges to the IP deny rules, so the usual conflict checks apply. An unknown key fails the config. A register key a config leaves out is reported as a red warning by `chol create`, `chol run` and `chol apply` (`query networks-not-denied`). The example config denies every key.

`[smart.dev-kits]` installs a language and its tools from `src/lib/smart_registers/dev_kits/` (one file per language, `[<language>]` with its components as sub-tables). Config shape is flat: `[smart.dev-kits.python] version = "3.13"` (required) and `uv = "0.9.0"` (a component = its version); a language with runtimes also needs `runtime = "<name>"` (`[smart.dev-kits.javascript] runtime = "node"`), and `version` is then the runtime's; versions are digits and dots and must match the register entry's `version` regex. Each register part is a `tools.toml`-style image entry (`image`, `copy`, `links`, `network`) with `$VERSION` replaced as plain text, plus `env` (sandbox variables, `$PROJECT` allowed), `context` (lines for the agent's sandbox notes) and `mounts` (project folders replaced by sandbox-only folders, see Kit). The chosen parts become image tools named `<language>` / `<language>-<component>` (they go through the kit build, the `tools` query and the build record like catalog tools); a language with runtimes has no interpreter: its table holds only `description`, `registry` and `[<language>.runtimes.<name>]`, each a part like an interpreter (tool name still `<language>`); a chosen component adds `[<language>.registry.network]` (the public registry, download only). Language-specific tools live here, not in `tools.toml` (uv and node moved; go will follow); generic tools stay in `tools.toml` and can `requires = ["dev-kits.<language>.<component>"]`, which the config must enable (no version added silently). No tool is installed by default. Python: the interpreter is copied from `python:X.Y-slim-trixie` (rpath to `../lib`, runtime libraries from the sandbox base), `python3` is not relinked. Design rule: share the lock file, not the venv: the sandbox venv is `UV_PROJECT_ENVIRONMENT=/home/agent/.venvs/<project>` (`UV_PYTHON_DOWNLOADS=never`), the user's `./.venv` is never written, and the agent tells the user to run `uv sync` on the host after a package change. JavaScript (runtime `node`: Node.js + npm from `node:X-trixie-slim`, npm registry on the runtime since npm ships with it): same rule for `node_modules`, which npm can't move: `mounts = ["node_modules"]` bind-mounts `/home/agent/.chol-mounts/node_modules` over the project's, in the sandbox only; the agent tells the user to run `npm install` on the host. Planned runtimes: deno, bun.

**Sandbox state** (`lib/sbx_state.py`, host only): compares the live network rules (`sbx policy ls <sandbox> --json`, read every time, no state file) with the desired rules, like `terraform plan`/`apply`. Only editable local rules scoped to the sandbox are managed; others are listed and left alone. Comparison is normalized (lowercase hosts, IPs as CIDR, `/**` for no path, `:443` ignored on HTTP hosts; `sbx` stores a `--method ANY` rule without `methods`, with the action `http:request:*`, read back as `ANY`); `sbx` commands use the value as given. Apply order keeps the sandbox closed: new deny rules, removals (allow rules first), then re-added and allow rules; `sbx` refuses a rule identical to an existing one. `--yes` (only with `--rules`, used by `chol create` on the sandbox it just made) skips the confirmation. Network rules only; the image, tools, mounts and secrets need a recreate.

**Build record** (`chol_build_*` in `lib/chol.sh`): `chol create` saves, once the sandbox is ready, what it fixed at creation (`render_config.py query build`: tools and dev-kits with their copy/link steps, dev-kit env variables, a digest of the dev-kit notes, dev-kit mounts, vcs, git identity, a digest of the kit templates and mount hook; plus a digest of `.sbx/<project>/env`) to `~/.local/share/chol/builds/<project>.state` (host, NUL-separated). `chol plan`/`apply` print the differences as a "recreate needed" list, `chol run` warns; `chol destroy` and a new `chol create` remove it. Image digests are not compared: a moved tag is not drift.

**Kit.** `chol create` generates the sbx kit (`render_config.py kit`: `<project>.yaml` with tool images pinned by digest, `<project>-context.md` with the chosen dev-kits' notes at the `<!-- @KIT:DEV-KITS@ -->` marker) on the host in `~/.local/share/chol/kits/<project>/`, outside the project, so the agent can't change it. Dev-kit `mounts` become a `lifecycle@1` capability at the `# @KIT:LIFECYCLE@` marker: the same root hook (`share/kit/mounts.py`, inlined, `python3 -I -c`) runs at `install` (before the agent attaches) and at `startup` (a restart drops mounts); it opens each folder one name at a time without following symlinks, calls `mount(2)` through ctypes (the base has no `mount`), and leaves a mounted folder alone. Tested on a real sbx: survives `sbx stop` + `chol run`. Sandbox variables: `chol create` writes the dev-kits' `env` (query `env`) then `.sbx/<project>/env` (which wins on the same name) to a temporary file passed to `sbx create --env-file`.

**Agents** (`[project.agents] enabled`, default `["claude"]`, only `claude` supported; Codex was removed until it gets its own rules): `lib/agents/<agent>.toml` (`[<agent>]` with `description` and `[<agent>.network]`, allow rules per method) holds what the agent needs beyond its sbx kit's own `network-policy@1` (the claude kit already allows `api.anthropic.com`, `downloads.claude.ai`, `platform.claude.com`, `claude.com`, `mcp-proxy.anthropic.com`, `bridge.claudeusercontent.com`): for Claude, GET on its update bucket. The rules of each enabled agent are added to the merged config (so `plan`/`apply` see them); `query project` gives `agent=` (the first), which `chol create` passes to `sbx create`; the build record holds `agents:`. `[project.agents.claude]` keeps its `git` and `permissions` tables.

**Merge rules** (enforced in `render_config.py`): a config can only *add* rules, never remove base ones. Unknown keys are rejected. The merged result is rejected on conflicts: a host both allowed and denied, an allowed IP inside a denied range, the same HTTP rule both allowed and denied, or a Claude permission in more than one of allow/ask/deny (a config rule in another list than a *recommended* rule of `share/claude-settings.toml` drops the recommended one instead; required rules can't be overridden). A permission rule listed in `[forbidden.values]` fails the config, and `share/claude-settings.toml` itself fails if a required or recommended entry is forbidden. `$PROJECT`, `$OWNER` and `$REPO` are replaced as plain text, never evaluated. With `[project.vcs] provider = "github"`, the git fetch/push rules for that one repository are generated automatically. Each tool in `tools.toml` brings its own network rules and requirements. When the config sits in the project, its path relative to the project root is passed to the query, and the deny rule `Edit(./<path>)` is added: the agent can't edit the config it runs under (a config that allows it fails). `chol create`, `run`, `plan` and `apply` refuse a config outside the project (`chol_require_config_in_project`); `check` and `settings` accept one. `chol create` refuses a project root of `/` or `$HOME` (a dotfiles repo at `~` would make it the root of any folder below) and prints the folder it mounts.

`render_config.py` uses a functional style: small pure functions that return `Parsed` values carrying a list of problems, combined with `merge_*`/`combine`/`pipe`. Errors are collected, not raised. Keep to that style and to the standard library.

**Self-hosting.** This repo runs in a sandbox made by `chol` itself: `chol.toml` (root) is this project's config, and `.claude/settings.json` is the output of `chol settings`. The kit lives on the host (`~/.local/share/chol/kits/chol/`), outside the project.

A change to `src/` does not reach the live sandbox until the user runs it on the host: `chol apply` for network rules, `chol destroy` + `chol create` for anything else (image, tools, mounts, secrets).

Project settings deny editing `chol.toml` and `.claude/settings.json`. Propose changes to them; the user makes them.

`README.md` is the end-user guide (install, project setup, create/run/plan/apply/remove).
