# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

sandman-mvp generates a locked-down Docker Sandbox (`sbx`) kit for running Claude Code or Codex on a single project: a microVM with default-deny networking, one read-write mount (the project), and credentials kept on the host.

This repo is the beta/MVP of a product called Sandman. Features will be added gradually, and the code will move step by step toward a cleaner version. Expect rough edges.

## Git workflow

Trunk-based: small changes, pushed often. While the project is an MVP without tests, `develop` is the trunk and `main` only receives releases: never commit directly to `main`. Once the project is clean, `main` will become the trunk, with releases cut from it.

## Commands

There is no build, test suite or linter config. The generator is bash plus one standard-library Python script (Python 3.11+, `tomllib`).

```bash
# Render a kit into a new folder (--output is required; the folder must not exist, its parent must)
src/make-sandbox.sh --config sandman.toml --output /path/to/sandman-mvp-sbx

# Validate a config and print its project name (no network, safe inside the sandbox)
python3 -I src/lib/render_config.py name sandman.toml

# Render step only (what make-sandbox.sh calls after copying the template)
python3 -I src/lib/render_config.py render src/lib/policy.base.toml src/lib/tools.toml CONFIG.toml OUT_DIR [CONFIG_PATH_IN_PROJECT]

# Query one value list of the merged, checked config (same checks as render; NUL-terminated
# entries, read with mapfile -d ''): project, allow-hosts, deny-hosts, http-rules, tools,
# networks-not-denied, or claude-settings (JSON). Used by the chol commands.
python3 -I src/lib/render_config.py query http-rules CONFIG.toml [CONFIG_PATH_IN_PROJECT]

# Check network values (hosts, IP ranges, URLs, HTTP paths) of configs, or of a rendered policy script
python3 -I src/template/kit-scripts/check_network_rules.py config src/lib/policy.base.toml src/lib/tools.toml sandman.toml
python3 -I src/template/kit-scripts/check_network_rules.py register src/lib/smart_registers/safe_websearch/topics/*.toml src/lib/smart_registers/networks/*.toml
python3 -I src/template/kit-scripts/check_network_rules.py policy scripts/sbx-policy.sh

# Check a project's .claude/settings.json against the kit's required rules
python3 -I scripts/check_claude_settings.py "$(pwd)"
```

A full render needs `docker buildx` and access to the tool image registries (`ghcr.io`, Docker Hub) to pin images by digest. `ghcr.io` is blocked inside this project's sandbox, so `make-sandbox.sh` only runs end to end on the host.

Always run Python with `-I`, as the scripts do.

**chol CLI** (in progress, replaces the generated kit scripts step by step; the product is being renamed Chol): `install.sh` links `~/.local/bin/chol` (or `$CHOL_BIN_DIR/chol`) to `src/bin/chol`, a dispatcher that runs `src/libexec/chol-<command>` with `CHOL_ROOT` set to `src/`. Commands so far:

```bash
src/bin/chol check network config|register|policy FILE...   # check_network_rules.py
src/bin/chol check settings [--config FILE]                  # .claude/settings.json vs the config's merged settings
src/bin/chol settings [--config FILE]                        # prints the required .claude/settings.json
src/bin/chol setup                   # sbx host settings, once per machine (restarts the sbx daemon), host only
src/bin/chol create [--config FILE] [--agent claude|codex]   # kit, sandbox, token, git, memory, rules, tools, verify; host only
src/bin/chol plan  [--config FILE]   # live network rules vs the config's (sbx_state.py plan --rules), host only
src/bin/chol apply [--config FILE]   # shows the plan, confirms, applies, checks again, host only
src/bin/chol run   [--config FILE]   # checks settings and rules, warns on drift, attaches (sbx run), host only
src/bin/chol verify [--config FILE]  # boundary checks from the host (kit's verify-boundary.sh), host only
src/bin/chol rm    [--config FILE]   # backs up ~/.claude (same folder as sbx-rm.sh), removes the sandbox, host only
src/bin/chol version                                         # src/VERSION
```

Shared bash functions live in `src/lib/chol.sh` (sourced by the commands). The config is `--config FILE`, or `chol.toml` at the project root (the git repository of the current folder). Commands read it at run time through `render_config.py query` (NUL-terminated entries, never evaluated); `chol plan`/`apply` write `query network-rules` to a temporary rules file, check it with `check_network_rules.py rules`, then pass it to `sbx_state.py --rules`, which refuses an empty one. The project root is the closest folder holding `.git`, found without running git (the project's `.git/config` is writable from the sandbox). `chol create` generates the kit (`render_config.py kit`: YAML with image digests, context) on the host in `~/.local/share/chol/kits/<project>/`, outside the project, so the agent can't change it.

## Architecture

**Pipeline** (`src/make-sandbox.sh`):
1. Copy `src/template/` to the `--output` folder.
2. Replace `__PROJECT__` in file names and contents.
3. `render_config.py render` merges three inputs: the base (`src/lib/policy.base.toml` plus `src/template/.claude/settings.json`), the tool catalog (`src/lib/tools.toml`) and the project config. It then rewrites the marked sections of the output: `# @POLICY:...@` in `scripts/sbx-policy.sh`, `# @KIT:BUILD@` in the kit YAML, `# @TOOLS:INSTALL@` in `scripts/sbx-create.sh`, `.claude/settings.json`, and the `__VCS_PROVIDER__`, `__GIT_NAME__`, `__GIT_EMAIL__`, `__REPO_URL__` and `__REPO_SLUG__` placeholders.
4. Copy the rendered settings to `.sbx/<project>/claude-settings.required.json`, the reference that `check_claude_settings.py` checks against.
5. Fail, and delete the output, if any placeholder or marker is left.
6. Copy the config, as is, to `.sbx/<project>/config.toml`.

**Network value checks** (`src/template/kit-scripts/check_network_rules.py`): one standard-library script (Python 3.10+; `config` mode needs 3.11+), shipped in every kit and used by the generator itself. It looks for injection and spoofing in hosts, IP ranges, URLs and HTTP paths (homoglyphs, invisible characters, shell metacharacters, IP obfuscation, traversal, multiple encodings). It runs in `make-sandbox.sh` (on the TOML inputs before generating, then on the rendered `sbx-policy.sh`), in `sbx-policy.sh` (before adding any rule), in `sbx-create.sh` (before creating) and in `agent.sh` (before starting). Other scripts can import it and call `check_values()`.

The template's scripts live in `src/template/kit-scripts/`, renamed to `scripts/` in the kit by `make-sandbox.sh`. That's on purpose: the deny rule `Edit(./scripts/**)` that protects the live sandbox's scripts matches any `scripts/` folder.

**Smart options** (`[smart]` in a config): higher-level settings expanded into ordinary rules by `render_config.py`. `[smart.safe-websearch] topics` picks sites from the register `src/lib/smart_registers/safe_websearch/topics/` (one file per top-level topic, named after it; nested topic tables, `cybersecurity::ai` = `[cybersecurity.ai]`, a topic includes its subtopics). Each URL becomes GET and HEAD allow rules on `host:443`, limited to its path and below if it has one. Register URLs are https only, with no port, userinfo, query string or fragment; `aliases` are other host names of the same site only (www, an old name that redirects), listed explicitly, never added automatically; a different service (CDN, package files, API) is its own URL entry. The generated rules do not restrict query strings: sbx `--query` only matches named parameters (`name=value`), with no documented "any query" match, so a request with a query string is still allowed. Accepted because the rules are GET/HEAD only, on legitimate sites an attacker does not control. `[smart.safe-websearch] bundles` picks named sets of topics from `src/lib/smart_registers/safe_websearch/bundles/` (one file per bundle, `[bundles.<name>]` with `description` and `includes`, topics only); every included topic must exist in the register. Unknown topics or bundles, a broken bundle file, and sites denied by a deny rule fail the render.

`[smart.networks]` denies groups of hosts and IP ranges by key (`tunnels = "deny"`; `"deny"` is the only value). The groups live in `src/lib/smart_registers/networks/`, one file per key (`[networks.<key>]` with `description`, `hosts`, `ips`): hosts go to the host deny rules, IP ranges to the IP deny rules, so the usual conflict checks apply. An unknown key fails the render. A register key a config leaves out is reported as a red warning by `make-sandbox.sh`, `sbx-create.sh` and `agent.sh` (the render still succeeds): the render lists them in the kit's `scripts/smart-warnings.sh`. The example config denies every key.

**Sandbox state** (`src/template/kit-scripts/sbx_state.py`, wrapped by the kit's `scripts/sbx-plan.sh` and `scripts/sbx-apply.sh`, host only): compares the live network rules (`sbx policy ls <sandbox> --json`, read every time, no state file) with the rule arrays of the kit's `sbx-policy.sh`, like `terraform plan`/`apply`. Only editable local rules scoped to the sandbox are managed; others are listed and left alone. Comparison is normalized (lowercase hosts, IPs as CIDR, `/**` for no path, `:443` ignored on HTTP hosts); `sbx` commands use the value as written in `sbx-policy.sh`. Apply order keeps the sandbox closed: new deny rules, removals (allow rules first), then re-added and allow rules; `sbx` refuses a rule identical to an existing one. Network rules only for now; the image, tools, mounts and secrets still need a recreate.

**Merge rules** (enforced in `render_config.py`): a config can only *add* rules, never remove base ones. Unknown keys are rejected. The merged result is rejected on conflicts: a host both allowed and denied, an allowed IP inside a denied range, the same HTTP rule both allowed and denied, or a Claude permission in more than one of allow/ask/deny. `$PROJECT`, `$OWNER` and `$REPO` are replaced as plain text, never evaluated. With `[project.vcs] provider = "github"`, the git fetch/push rules for that one repository are generated automatically. Each tool in `tools.toml` brings its own network rules and requirements. When the config sits in a git repository, `make-sandbox.sh` passes its path relative to the repository root, and the render adds the deny rule `Edit(./<path>)`: the agent can't edit the config it runs under (a config that allows it fails the render).

`render_config.py` uses a functional style: small pure functions that return `Parsed` values carrying a list of problems, combined with `merge_*`/`combine`/`pipe`. Errors are collected, not raised. Keep to that style and to the standard library.

**Self-hosting.** This repo runs in a sandbox generated by itself:
- `sandman.toml` (root) is this project's config.
- The root `scripts/`, `.sbx/` and `.claude/settings.json` are its rendered output, copied from the `--output` folder. They define the sandbox Claude runs in. A render inside the repo (`src/*-sbx/`) is gitignored.

So a change to `src/template/` or `src/lib/` does not reach the live sandbox until the user re-renders on the host, copies the output to the root, and recreates the sandbox (`scripts/sbx-rm.sh`, then `scripts/sbx-create.sh`).

Project settings deny editing `scripts/**`, `.sbx/**` and `.claude/settings.json` at the root. Change the generator (`src/`) instead.

`src/template/kit-scripts/README.md` is the end-user guide for a generated kit (prerequisites, create/run/remove steps).
