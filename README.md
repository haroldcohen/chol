<p align="center">
  <img src="docs/assets/chol-logo.svg" alt="Chol logo" width="200">
</p>

# Chol

*Chol* (חול) is Hebrew for **sand**, as in sandbox. It is also the name of a mythical
bird that Jewish tradition identifies with the **phoenix**, reborn from its own ashes
(Job 29:18).

Both fit. Chol puts your coding agent in a sandbox. When it is time to rebuild that
sandbox, Chol removes it and brings it back from one config file, with the agent's
memory restored.

Claude Code running in a Docker Sandbox: a microVM with its own kernel,
a default-deny network, one read-write mount (the project), and credentials kept
on the host. `chol` creates and manages that sandbox from one config file,
`chol.toml`, at the root of the project.

**Sandboxing as code**, for AI agents: the whole sandbox (network rules, tools,
mounts, Claude's permissions) is described in that one versioned file. `chol plan`
shows how the live network rules differ from it and `chol apply` brings them back
in line; a recreate rebuilds everything else from the same file. The agent can read
the policy that confines it, but never edit it: the file is protected in the sandbox
and checked from the host.

Beta: expect rough edges.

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

---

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

## Set up a project

1. Write `chol.toml` at the project root, starting from `src/config.example.toml`.
2. Claude settings: `chol settings > .claude/settings.json` for a new project.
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

## 1. Host settings (once per machine)

```bash
chol setup
```

Restarts the sbx daemon, so running sandboxes are interrupted.

## 2. Create the sandbox (once)

```bash
chol create
```

The agent is Claude Code (`[project.agents] enabled = ["claude"]`, the default; the
only agent for now). The rules it needs beyond what its sbx kit allows, such as its
updates, come from `lib/agents/claude.toml` and are added automatically: no need to
list them in your config.

Generates the kit on the host (`~/.local/share/chol/kits/<project>/`, outside the
project), copies the skills of `[smart.agents.skills]` into the project, creates the sandbox, asks for the GitHub token (stored for this sandbox
only), sets the agent's git identity and the SSH-to-HTTPS rewrite inside the sandbox,
restores Claude's memory from the latest backup (if any), applies the network rules,
installs the tools listed in `[project.tools]` and runs `chol verify`. If any step
fails, the sandbox is removed. Your host git config (remote, identity) is never touched.

## 3. Start working

```bash
chol run
```

Sign in to the agent on first use, and again after each recreate (credentials are
never backed up). Check GitHub access from inside the sandbox with `git ls-remote origin`.

Claude runs with permission prompts: bypass mode (YOLO) is disabled in
`.claude/settings.json`.

To copy text from Claude to the host, hold Shift while selecting (terminal copy), or
use a terminal that supports OSC 52 (kitty, WezTerm, foot, Alacritty).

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

## Change the network rules

Edit `chol.toml`, then:

```bash
chol plan     # what would change: + added, - removed, ~ skill that differs (reads only)
chol apply    # shows the plan, asks, applies (network rules and skills), checks again
```

Only this sandbox's own local rules are managed: global, org and kit rules are listed,
never changed. A rule added by hand with `sbx policy` is removed by `chol apply`.
`chol run` warns when the live rules differ from the config.

The image, tools, mounts and secrets still need a recreate (below). `chol create`
records what it built the sandbox from (tools and dev-kits, version control and git
identity, kit, `.sbx/<project>/env`), on the host in `~/.local/share/chol/builds/<project>.state`.
`chol plan` and `chol apply` compare it with the config and list what only a recreate
changes; `chol run` warns:

```
Recreate needed (chol destroy, then chol create): the sandbox was built from another config.
+ tool javascript: image node:24-trixie-slim
```

A sandbox created before this record existed is reported as not recorded: recreate it
once to start tracking.

## Remove or recreate the sandbox

Always remove it with `chol destroy`, not `sbx rm`: it backs up Claude's memory and history
(`~/.claude`, without credentials or skills) to `~/.local/share/sbx-memory/<project>/`
first, and aborts if the backup fails. `chol create` restores the latest backup.

```bash
chol destroy
chol create
```

Old backups are never deleted automatically.

## Checks

Every command checks the network rules before using them, and stops if one looks
spoofed (see [Spoof-proof network rules](#spoof-proof-network-rules)).
`chol create`, `chol run` and `chol apply` also print, in red, the `[smart.networks]`
groups the config does not deny (tunnels, request catchers, cloud metadata...).

```bash
chol check network config chol.toml   # network values of a config
chol check settings                   # .claude/settings.json (and .local) against the config
chol verify                           # boundary checks from the host
chol log                              # recent network requests: what was allowed or blocked
chol policy                           # active network rules of the sandbox (wide table, in less -S)
```

## Day-to-day sbx commands

```bash
sbx ls                                    # list sandboxes
sbx                                       # interactive dashboard
sbx exec <project> -- bash                # shell inside the sandbox
sbx stop <project>                        # pause, keeps login and state
```

## License

Chol is licensed under the [Apache License 2.0](LICENSE). If you redistribute it,
modified or not, keep the [NOTICE](NOTICE) file and the copyright notices.
"Chol" is the project's name: forks may not use it in a way that suggests they
are Chol or are endorsed by it (section 6 of the license).
