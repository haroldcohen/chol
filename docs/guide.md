# Chol guide

Everything about Chol, section by section. New here? Start with the [README](../README.md).

- [Install (once per machine)](#install-once-per-machine)
- [Host settings (once per machine)](#host-settings-once-per-machine)
- [Set up a project](#set-up-a-project)
- [Create the sandbox](#create-the-sandbox)
- [Start working](#start-working)
- [Agents: Claude Code and Mistral Vibe](#agents-claude-code-and-mistral-vibe)
- [Change the network rules](#change-the-network-rules)
- [Remove or recreate the sandbox](#remove-or-recreate-the-sandbox)
- [Languages (dev-kits)](#languages-dev-kits)
- [Skills](#skills)
- [Claude settings](#claude-settings)
- [Spoof-proof network rules](#spoof-proof-network-rules)
- [Checks](#checks)
- [Day-to-day sbx commands](#day-to-day-sbx-commands)

## Install (once per machine)

```bash
git clone https://github.com/haroldcohen/chol.git
cd chol
./install.sh                 # links ~/.local/bin/chol to src/bin/chol
chol version
```

`CHOL_BIN_DIR=/some/bin ./install.sh` installs elsewhere; `./install.sh --uninstall`
removes the link. Update with `git pull` in the clone.

Prerequisites:

- `sbx` installed and signed in (`sbx login`).
- `docker` with `buildx` (tool images are pinned by digest when the sandbox is created).
- bash 4 or later (macOS ships bash 3.2: `brew install bash`).
- `python3` 3.11 or later.

## Host settings (once per machine)

```bash
chol setup
```

Restarts the sbx daemon, so running sandboxes are interrupted.

## Set up a project

1. Write `chol.toml` at the project root: run `chol init` there. It names the sandbox
   after the folder, takes the GitHub repository from `origin` (`provider = "none"`
   without one), denies every `[smart.networks]` group and lists the other options as
   comments. It never replaces an existing file, not even a symlink.
   `src/config.example.toml` explains every option.
2. Claude settings (Claude's sandbox only): `chol settings > .claude/settings.json` for a new project.
   With existing settings, keep them, but they must contain Chol's required settings
   and none of its forbidden ones (see [Claude settings](#claude-settings)):
   `chol check settings` lists what is wrong, and `chol create` and `chol run`
   refuse to start until it passes.
3. GitHub (`[project.vcs] provider = "github"`):
   - the project is a git repository whose `origin` is the configured repository
     (`origin` can stay on SSH: inside the sandbox, git rewrites it to HTTPS);
   - a fine-grained token with access to that repository only: Contents read/write
     (add Pull requests read/write if the agent opens PRs);
   - no global GitHub secret (`sbx secret ls -g`; remove one with `sbx secret rm -g github`).
4. Optional sandbox environment variables in `.sbx/<project>/env` (`KEY=value` per
   line, no secrets). Read at creation: recreate the sandbox after changing it.
   A variable set there wins over the same one from a dev-kit (below).
5. Already used Claude on this project outside a sandbox? Bring its memory along,
   before `chol create`:

   ```bash
   chol import              # memory only (~/.claude/projects/<folder>/memory)
   chol import --sessions   # also the session transcripts, to resume old conversations
   ```

   Packs only this project's folder of the host's `~/.claude` (no credentials, settings
   or other projects) as a backup in `~/.local/share/sbx-memory/<project>/`, which
   `chol create` restores. Transcripts hold everything those sessions saw (file
   contents, command output, pasted text): import them only if you need them. It
   refuses if the sandbox exists, or if a backup is already there (`--force` puts the
   import in its place: `chol create` restores the newest backup only).

The agent can't edit the config (`Edit(./chol.toml)` is denied in the required Claude
settings): config changes are yours to make, on the host.

Every command finds the project from the current folder (the closest folder holding
`.git`) and reads `chol.toml` there; `--config FILE` uses another file. `create`, `run`,
`plan` and `apply` refuse a config outside the project: it is shared with the team and
protected from the agent only there. `create` prints the project folder it mounts
read-write, and refuses `/` and your home folder.

## Create the sandbox

```bash
chol create
```

The agent is Claude Code by default (`[project.agents] enabled = ["claude"]`); see
[Agents](#agents-claude-code-and-mistral-vibe) for Mistral Vibe. The sandbox is named
`<project>-<agent>` (`my-app-claude`). The rules an agent needs beyond what its sbx kit
allows, such as Claude's updates, come from `lib/agents/<agent>.toml` and are added
automatically, to that agent's sandbox only: no need to list them in your config.

A sandbox created before Chol 0.9 is named after the project alone (`my-app`): Chol
still uses it for Claude, with a notice. Recreate it (`chol destroy`, then `chol create`)
to give it its new name.

Creates one sandbox per enabled agent (only AGENT's with `-a AGENT`), and skips those
that already exist: after enabling a new agent, `chol create` makes just its sandbox. It
prints, in blue, how many sandboxes it will create, and at the end the command that opens
each one.

It copies the skills of `[smart.agents.skills]` into the project once, then for each
sandbox: generates the kit on the host (`~/.local/share/chol/kits/<project>-<agent>/`,
outside the project), creates the sandbox, asks for the agent's API key if it needs one
(Vibe: Mistral) and the GitHub token (both stored for this sandbox only), sets the
agent's git identity and the SSH-to-HTTPS rewrite inside the sandbox, restores the
agent's memory from the latest backup (if any), applies the network rules, installs the
tools listed in `[project.tools]` and runs `chol verify`. If any step fails, or on
Ctrl-C, every sandbox this run created is removed (with its kit and build record): the
project keeps the sandboxes it had before. Your host git config (remote, identity) is
never touched.

## Start working

```bash
chol run
```

Sign in to the agent on first use, and again after each recreate (credentials are
never backed up). Check GitHub access from inside the sandbox with `git ls-remote origin`.

Claude runs with permission prompts: bypass mode (YOLO) is disabled in
`.claude/settings.json`.

To copy text from Claude to the host, hold Shift while selecting (terminal copy), or
use a terminal that supports OSC 52 (kitty, WezTerm, foot, Alacritty).

## Agents: Claude Code and Mistral Vibe

One project, one `chol.toml`, one sandbox per agent. Enable the agents you use; the
first is the default. `chol create`, `plan`, `apply` and `destroy` cover every sandbox
of the project; the other sandbox commands (`run`, `verify`, `log`, `policy`,
`settings`, `import`) work on the default agent's, and `-a NAME` (`--agent NAME`) picks
another (`chol create -a NAME` creates only that one):

```toml
[project.agents]
enabled = ["claude", "vibe"]
```

```bash
chol create           # my-app-claude and my-app-vibe: asks for your Mistral API key (stored for this sandbox only)
chol run              # starts Claude in the project
chol run -a vibe      # starts Vibe in the project
```

`chol plan` and `chol apply` also list an enabled agent without a sandbox (`chol create`
makes it) and a sandbox whose agent is no longer enabled (`chol destroy` removes it).

Both sandboxes mount the same project folder, read-write. Two agents editing the same
files at once is up to you: git shows the conflicts.

**Vibe's version.** The sbx Vibe image ships a Vibe too old for Chol's settings, so Chol
installs its own, at a version it has tested with them (in `lib/agents/vibe.toml`,
updated with Chol's releases). To use another, at least 3.2.4:

```toml
[project.agents.vibe]
version = "3.2.7"
```

**Vibe's settings are yours**, in the project's `.vibe/config.toml` (Vibe asks once
whether to trust the folder). Its default mode is accept-edits: Chol writes
`default_approval_policy = "accept-edits"` to the sandbox's `~/.vibe/config.toml` when
that file is missing, and your project file wins over it.

**Chol's locks** come on top: the kit writes them, from `src/share/vibe-settings.toml`,
to `/etc/mistral-vibe/managed_config.toml` in the sandbox, owned by root, where they win
over every other setting. `chol settings -a vibe` prints them (nothing to copy). They
are: no auto-approve (whatever the flags or `/config` say), nothing outside the project,
web pages fetched through the sandbox's network rules (not by Mistral's servers), no
telemetry or update checks, the protected files below denied to its file tools, the
project's secrets (`.env`, `secrets/`, `*.pem`, `*.key`) denied to its read tool, and
Claude's denied commands (git remotes, force pushes, credentials) denied to its shell.
A list there replaces yours: a `denylist` of `[tools.bash]`, `[tools.write_file]`,
`[tools.edit]` or `[tools.read_file]` in your `.vibe/config.toml` is ignored. Vibe's
sandbox notes go to `~/.vibe/AGENTS.md`; the project's own `AGENTS.md` comes first.

**Protected files.** No agent can edit them with its file tools, in any sandbox: the
config (`chol.toml`), `.sbx/`, `.claude/settings.json` and `settings.local.json`,
installed skills, `.vibe/`, `.agents/`, `.mcp.json`, `.git/hooks/`, `.git/config`,
`.envrc`, `.vscode/`, `.idea/`. Each agent's instructions belong to it: Claude edits
`CLAUDE.md` but not `AGENTS.md`, Vibe the other way round. `.github/workflows/` is not
protected.

**Limits, for now.** The agent has passwordless `sudo` in its sandbox, so every lock
inside the VM (these settings, the protected files) stops the agent's tools, not a
determined root shell. In Vibe, a shell command that writes a protected file asks you
first rather than being denied. The hard walls are outside the VM: the network rules,
the single mounted folder, credentials on the host. Vibe's `~/.vibe` also outlives
`chol destroy`: sbx keeps the sandbox's volume. These are being worked on.

`chol verify -a vibe` checks that Chol's Vibe is the one installed, at the pinned
version, that its settings are owned by root and not writable by the agent, and that
`vibe` on the sandbox's PATH is Chol's.

## Change the network rules

Edit `chol.toml`, then:

```bash
chol plan     # what would change, sandbox by sandbox: + added, - removed, ~ skill that differs (reads only)
chol apply    # shows every plan, asks once, applies (network rules and skills), checks again
```

Both cover every sandbox of the project. Only each sandbox's own local rules are
managed: global, org and kit rules are listed, never changed. A rule added by hand with `sbx policy` is removed by `chol apply`.
`chol run` warns when the live rules differ from the config.

The image, tools, mounts and secrets still need a recreate (below). `chol create`
records what it built the sandbox from (tools and dev-kits, version control and git
identity, kit, `.sbx/<project>/env`), on the host in `~/.local/share/chol/builds/<project>-<agent>.state`.
`chol plan` and `chol apply` compare it with the config and list what only a recreate
changes; `chol run` warns:

```
Recreate needed (chol destroy, then chol create): the sandbox was built from another config.
+ tool javascript: image node:24-trixie-slim
```

A sandbox created before this record existed is reported as not recorded: recreate it
once to start tracking.

## Remove or recreate the sandboxes

Always remove them with `chol destroy`, not `sbx rm`. It lists every sandbox of the
project (including one whose agent is no longer enabled), asks once, then for each:
backs up the agent's memory and history (Claude's `~/.claude`, without credentials or
skills; Vibe's `~/.vibe`, without `.env` or Chol's notes) to
`~/.local/share/sbx-memory/<project>/<agent>-<date>.tgz` and removes the sandbox. If a
backup fails, it stops: that sandbox and the next ones are kept. `chol create` restores
each agent's latest backup.

```bash
chol destroy
chol create
```

Old backups are never deleted automatically.

## Languages (dev-kits)

`[smart.dev-kits]` installs a language and its tools, with the network rules they
need and nothing more. Versions are pinned (no "latest"), images by digest.

```toml
[smart.dev-kits.python]
version = "3.13"   # the project's Python, copied from the official python image
uv = "0.9.0"       # uv, and PyPI (download only)

[smart.dev-kits.javascript]
runtime = "node"   # node for now; deno and bun to come
version = "24"     # the project's Node.js and npm (official node image), and the npm registry (download only)
```

Your venv stays yours: the sandbox has its own, outside the project
(`UV_PROJECT_ENVIRONMENT`), and never writes into `./.venv`. The two share
`pyproject.toml` and `uv.lock`: when the agent adds a package, it asks you to run
`uv sync` on the host. Keep `version` in line with the project's `.python-version`.

Same for `node_modules`: in the sandbox, the project's `./node_modules` is replaced by
a sandbox-only folder (a mount made when the sandbox starts), so the agent's packages
never reach your host and yours never reach the sandbox. The two share `package.json`
and `package-lock.json`: when the agent adds a package, it asks you to run
`npm install` on the host. Keep `version` in line with the project's `.nvmrc` or
`engines`. npm holds back packages' install scripts until approved; the agent asks
you before approving one. `node` is no longer a tool: use the dev-kit.

A tool that needs a dev-kit says so: `pre-commit` needs `uv`, and the config is
rejected until `[smart.dev-kits.python]` sets it. Python and JavaScript for now;
more languages will follow. Changing a dev-kit needs a recreate (`chol plan` shows it).

## Skills

`[smart.agents.skills]` installs Claude Code skills from public GitHub repositories,
listed by repository: `owner.repo = [{ path = "path/skill-dir", commit = "" }, ...]`.

```toml
[smart.agents.skills]
# https://github.com/anthropics/skills/tree/main/skills/pdf
anthropics.skills = [
 {path = "skills/pdf", commit = ""},
]
obra.superpowers = [
 {path = "skills/verification-before-completion", commit = ""},
]
```

Each skill lands in `.claude/skills/<skill-dir>/` (`path = "."` takes a skill at the
repository root, named after the repository). `commit` is optional: empty, the skill
follows the latest commit of the repository's default branch; a full commit id
(40 characters) fixes it.

Skills go through `chol plan` and `chol apply`, with the network rules:

```bash
chol plan    # + skill to install, ~ skill that differs (files added, removed, changed)
chol apply   # shows the plan, asks once, applies the rules and installs the skills
```

`chol apply` installs exactly the commits `chol plan` showed, and `chol create`
installs the skills before creating the sandbox. A skill about to be installed without
a pinned commit gets a red warning, and a confirmation (y/N): `chol apply` asks it with
its own, `chol create` asks it before creating anything. A skill following the latest commit
shows up in `chol plan` when its repository changes; so does a local edit. Skills are
instructions for the agent from a third party: read them before use, and the changes
before committing them (`git diff`). The download runs on the host (from
`codeload.github.com`): the sandbox needs no network rule for it. Skills stay in the
project after `chol destroy`, and a skill removed from the config is left in place. The
agent is denied editing `.claude/skills/<name>/`: add the rules `chol settings` prints
to `.claude/settings.json`.

### Skills that need packages

A skill that calls tools lists them, as a table:

```toml
[[smart.agents.skills.unclebob.ub-mode]]
commit = "3be5aad3dd2400ef23b15680969f4bcd3b6d7b8b"
requires = ["dev-kits.python.uv"]
dependencies = [
 "https://github.com/unclebob/crapper@fdd0c01387e4211c74b23c2cdd11c06d90883838",
 "https://github.com/unclebob/dryer@ad371d460854b937039410d2c3889a4da94a753a",
 "https://github.com/unclebob/mutator@264dc965fa79b60942018143e7e323b517635a69",
]
overrides = ["tree-sitter-language-pack==1.9.1"]
```

- `requires`: what installs the packages. `dev-kits.python.uv` only, for now; enable
  it in `[smart.dev-kits.python]`.
- `dependencies`: `https://github.com/owner/repo@<full commit id>` (the package is named
  after the repository), `name @ https://github.com/owner/repo@<full commit id>`, or
  `name==version` from PyPI. No branch: the install is the same every time.
- `overrides`: same forms; replaces a package wherever something requires it.

`chol create` installs them in the sandbox as one uv tool: the first dependency is the
tool, the others share its environment (so they can import each other), and all their
commands go on the PATH. The config gets read-only git fetch rules for the GitHub
repositories of the packages, nothing more (PyPI comes with the uv dev-kit). The
packages are part of the build record: a change shows in `chol plan` as a recreate.

## Claude settings

`src/share/claude-settings.toml` sorts the settings of `.claude/settings.json` into
three levels:

- **required**: must be present with the same value (deny rules for secrets and git
  remotes, bypass mode disabled, no claude.ai session link in commits). Rules in
  `[project.agents.claude.permissions]` of `chol.toml` are required too.
- **recommended**: printed by `chol settings`, not checked (read-only git commands,
  git commit and push in `allow`).
- **forbidden**: must not appear in `.claude/settings.json` or
  `.claude/settings.local.json`: commands that supply credentials (`apiKeyHelper`...),
  environment variables that redirect API traffic or hold credentials, bypass mode,
  `allow` rules for every command (`Bash`, `Bash(*)`), auto-approval of every MCP
  server in `.mcp.json`.

A rule in `chol.toml` in another list than a recommended one replaces it. To keep git
commit and push behind a prompt:

```toml
[project.agents.claude.permissions]
ask = ["Bash(git commit:*)", "Bash(git push:*)"]
```

Required rules can't be overridden, and forbidden ones are rejected in `chol.toml` too.
Run `chol settings` again after changing the permissions, and update
`.claude/settings.json` (the agent can't edit it).

## Spoof-proof network rules

**A network rule that looks right is not always right.** `gіthub.com` can hide a
Cyrillic `і`, and `2130706433` is `127.0.0.1` in disguise. Chol checks every host,
IP range, URL and HTTP path it allows or denies against **25 spoofing and injection
patterns**, and refuses to touch the sandbox if one matches. A few of them:

| Attack | Example | Caught as |
|---|---|---|
| Homoglyph | `gіthub.com` (Cyrillic `і`) | possible homoglyph |
| Invisible character | `git\u200bhub.com` (zero-width space) | invisible character |
| Shell injection | `github.com;curl`, `$(id).com` | shell metacharacter or command substitution |
| Obfuscated IP | `0x7f.1`, `2130706433` | obfuscated IP address |
| Path traversal | `/../etc`, `/%252e%252e/x` | path traversal, encoded or not |
| Multiple encoding | `%252e` (`.` encoded twice) | multiple percent-encoding |

**Safe web search, checked too.** `[smart.safe-websearch]` lets the agent browse
curated sites by topic (read-only GET and HEAD rules). The register behind it goes
through the same checks: when it is used, like any other rule, and in CI, where the
`security` workflow checks every topic file a push or pull request changes.

```bash
chol check network config chol.toml   # run the checks on a config yourself
```

## Checks

Every command checks the network rules before using them, and stops if one looks
spoofed (see [Spoof-proof network rules](#spoof-proof-network-rules)).
`chol create`, `chol run` and `chol apply` also print, in red, the `[smart.networks]`
groups the config does not deny (tunnels, request catchers, cloud metadata...).

```bash
chol check network config chol.toml   # network values of a config
chol check settings                   # .claude/settings.json (and .local) against the config (Claude only)
chol verify                           # boundary checks from the host
chol log                              # recent network requests: what was allowed or blocked
chol policy                           # active network rules of the sandbox (wide table, in less -S)
```

## Day-to-day sbx commands

```bash
sbx ls                                    # list sandboxes
sbx                                       # interactive dashboard
sbx exec <project>-claude -- bash         # shell inside the sandbox
sbx stop <project>-claude                 # pause, keeps login and state
```
