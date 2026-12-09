# __PROJECT__ sbx

Claude Code (or Codex) running in a Docker Sandbox: a microVM with its own kernel,
a default-deny network, one read-write mount (this folder), and credentials kept
on the host. The sandbox is named `__PROJECT__`. Run the steps below in order.

---

## Prerequisites

- `sbx` installed and signed in (`sbx login`).
- bash 4 or later (macOS ships bash 3.2: `brew install bash`).
- Version control: `__VCS_PROVIDER__` (`[project.vcs] provider` in the sandbox config).
  With `none`, skip the three GitHub items below: no token, no git setup.
- GitHub: this folder is a git repo whose `origin` is `__REPO_URL__`
  (`sbx-create.sh` refuses to run otherwise). `origin` can stay on SSH:
  inside the sandbox, git rewrites it to HTTPS.
- GitHub: a fine-grained token with access to `__REPO_SLUG__` only:
  Contents read/write (add Pull requests read/write if the agent opens PRs).
- GitHub: no global GitHub secret (`sbx secret ls -g`). Remove one with
  `sbx secret rm -g github`.

## Existing project

- Keep your own `.claude/settings.json` if you have one, but it must contain
  everything from `.sbx/__PROJECT__/claude-settings.required.json`.
  `python3 -I scripts/check_claude_settings.py` lists what is missing; `sbx-create.sh`
  and `agent.sh` refuse to run until it passes.
- Optional: sandbox environment variables in `.sbx/__PROJECT__/env`
  (`KEY=value` per line, no secrets). Read at creation: recreate the sandbox
  after changing it.
- `.sbx/__PROJECT__/config.toml` is the config this kit was generated from: change
  it and render the kit again (`make-sandbox.sh --config`) to change the sandbox.
  The agent can't edit it (`.sbx/**` is denied), nor the config the kit was rendered
  from when it sits in the project's git repository (`Edit(./<its path>)` is denied).
  Config changes are yours to make, on the host.
- Needs `python3` 3.10 or later on the host (settings and network rule checks).

## 1. Host settings (once per machine)

```bash
./scripts/sbx-setup.sh
```

Restarts the sbx daemon, so running sandboxes are interrupted.

## 2. Create the sandbox (once)

```bash
./scripts/sbx-create.sh          # Claude Code
./scripts/sbx-create.sh codex    # or Codex
```

Creates the sandbox, asks for the GitHub token (stored for this sandbox only),
sets the agent's git identity and the SSH-to-HTTPS rewrite inside the sandbox,
restores Claude's memory from the latest backup (if any), applies the network
rules, installs the tools listed in the sandbox config (`[project.tools]`) and
runs `verify-boundary.sh`. If any step fails, the sandbox is removed.
Your host git config (remote, identity) is never touched.

## 3. Start working

```bash
./scripts/agent.sh
```

Sign in to the agent on first use, and again after each recreate (credentials
are never backed up). Check GitHub access from inside the sandbox with
`git ls-remote origin`.

Claude runs with permission prompts: bypass mode (YOLO) is disabled in
`.claude/settings.json`.

To copy text from Claude to the host, hold Shift while selecting (terminal copy),
or use a terminal that supports OSC 52 (kitty, WezTerm, foot, Alacritty).

## Remove or recreate the sandbox

Always remove it with `sbx-rm.sh`, not `sbx rm`: it backs up Claude's memory
and history (`~/.claude`, without credentials or skills) to
`~/.local/share/sbx-memory/__PROJECT__/` first, and aborts if the backup fails.
`sbx-create.sh` restores the latest backup.

Needed after changing the kit (`.sbx/__PROJECT__/`) or to replace the token:

```bash
./scripts/sbx-rm.sh
./scripts/sbx-create.sh
```

Old backups are never deleted automatically.

## Day-to-day commands

```bash
sbx ls                                    # list sandboxes
sbx                                       # interactive dashboard
sbx policy ls __PROJECT__ --wide | less -S
sbx policy log __PROJECT__                # what was allowed or blocked
sbx exec __PROJECT__ -- bash              # shell inside the sandbox
sbx stop __PROJECT__                      # pause, keeps login and state
./scripts/sbx-policy.sh                   # reapply network rules
./scripts/sbx-plan.sh                     # compare the live network rules with the kit's
./scripts/sbx-apply.sh                    # make them match, without recreating (asks first)
./scripts/verify-boundary.sh              # recheck the boundary
python3 -I scripts/check_network_rules.py policy scripts/sbx-policy.sh   # check the network rules
```

`sbx-policy.sh`, `sbx-create.sh` and `agent.sh` run that check themselves and stop
if a host, IP range or path looks unsafe (homoglyph, injection, obfuscated IP...).

`sbx-create.sh` and `agent.sh` also print, in red, the `[smart.networks]` groups the
sandbox config does not deny (tunnels, request catchers, cloud metadata...), listed in
`scripts/smart-warnings.sh`. To deny them, change the config and render the kit again.

`sbx-plan.sh` reads the live rules (`sbx policy ls --json`) and lists what
`sbx-apply.sh` would add (+) and remove (-). Only this sandbox's own local rules are
managed: global, org and kit rules are listed, never changed. A rule added by hand
that is not in the kit is removed by `sbx-apply.sh`. After rendering the kit again,
copy it in and run `sbx-apply.sh` to apply the new network rules: no recreate needed.

Rules added with `sbx policy` apply immediately.
