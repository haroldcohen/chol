# sandman-mvp sbx

Claude Code (or Codex) running in a Docker Sandbox: a microVM with its own kernel,
a default-deny network, one read-write mount (this folder), and credentials kept
on the host. The sandbox is named `sandman-mvp`. Run the steps below in order.

---

## Prerequisites

- `sbx` installed and signed in (`sbx login`).
- bash 4 or later (macOS ships bash 3.2: `brew install bash`).
- Version control: `github` (`[project.vcs] provider` in the sandbox config).
  With `none`, skip the three GitHub items below: no token, no git setup.
- GitHub: this folder is a git repo whose `origin` is `git@github.com:haroldcohen/sandman-mvp.git`
  (`sbx-create.sh` refuses to run otherwise). `origin` can stay on SSH:
  inside the sandbox, git rewrites it to HTTPS.
- GitHub: a fine-grained token with access to `haroldcohen/sandman-mvp` only:
  Contents read/write (add Pull requests read/write if the agent opens PRs).
- GitHub: no global GitHub secret (`sbx secret ls -g`). Remove one with
  `sbx secret rm -g github`.

## Existing project

- Keep your own `.claude/settings.json` if you have one, but it must contain
  everything from `.sbx/sandman-mvp/claude-settings.required.json`.
  `python3 -I scripts/check_claude_settings.py` lists what is missing; `sbx-create.sh`
  and `agent.sh` refuse to run until it passes.
- Optional: sandbox environment variables in `.sbx/sandman-mvp/env`
  (`KEY=value` per line, no secrets). Read at creation: recreate the sandbox
  after changing it.
- Needs `python3` 3.10 or later on the host (settings check).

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
`~/.local/share/sbx-memory/sandman-mvp/` first, and aborts if the backup fails.
`sbx-create.sh` restores the latest backup.

Needed after changing the kit (`.sbx/sandman-mvp/`) or to replace the token:

```bash
./scripts/sbx-rm.sh
./scripts/sbx-create.sh
```

Old backups are never deleted automatically.

## Day-to-day commands

```bash
sbx ls                                    # list sandboxes
sbx                                       # interactive dashboard
sbx policy ls sandman-mvp --wide | less -S
sbx policy log sandman-mvp                # what was allowed or blocked
sbx exec sandman-mvp -- bash              # shell inside the sandbox
sbx stop sandman-mvp                      # pause, keeps login and state
./scripts/sbx-policy.sh                   # reapply network rules
./scripts/verify-boundary.sh              # recheck the boundary
```

Rules added with `sbx policy` apply immediately.
