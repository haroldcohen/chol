<p align="center">
  <img src="docs/assets/chol-logo.svg" alt="Chol logo" width="200">
</p>

<h1 align="center">Chol</h1>

<p align="center">
  <b>Let Claude Code or Mistral Vibe work on its own, without giving it your machine.</b><br>
  One file turns your project into a locked-down sandbox.
</p>

---

*Chol* (חול) is Hebrew for **sand**, as in sandbox. It is also the name of the
**phoenix** in Jewish tradition. Fitting: Chol puts your agent in a microVM sandbox (Docker Sandbox), and
when you rebuild it, it comes back from its ashes with its memory intact.

## Why Chol

Letting an AI agent run commands without supervision is great, until it reads
your SSH keys, pushes to the wrong repo or sends your code somewhere it shouldn't.
Chol lets the agent go fast and keeps everything else out of reach.

- 🔒 **Your machine stays yours.** The agent runs in a microVM with its own kernel. It sees one folder, your project, and nothing else.
- 🌐 **Closed network by default.** Nothing goes out unless your config allows it. Tunnels, webhook catchers and cloud metadata are blocked in one line.
- 🔑 **No secrets inside.** Credentials stay on the host. The agent gets a GitHub token limited to your project's repository.
- 🛡️ **Rules that can't be faked.** `gіthub.com` with a Cyrillic `і`? `2130706433` hiding `127.0.0.1`? Chol checks every rule for 25 spoofing tricks and refuses to start if one matches.
- 📄 **Sandboxing as code.** Everything lives in `chol.toml`, versioned with your project. `chol plan` shows the changes, `chol apply` makes them, like Terraform.
- 🔁 **Rebuild anytime.** `chol destroy` then `chol create` gives you a fresh sandbox, with the agent's memory restored.
- 🤖 **Claude Code, Mistral Vibe, or both.** One config, one sandbox per agent, all created at once: `chol run` for Claude, `chol run -a vibe` for Vibe.
- 🚫 **The agent can't loosen its own leash.** It can read the config that confines it, never edit it.

## Get started in 2 minutes

**1. Install Chol** (once per machine)

```bash
git clone https://github.com/haroldcohen/chol.git
cd chol && ./install.sh
chol setup
```

You need Docker Sandboxes (`sbx`, signed in), Docker with `buildx`, bash 4+ and Python 3.11+.

**2. Describe your sandbox** in `chol.toml`, at the root of your project:

```bash
chol init
```

It writes a starter config: the project's name and GitHub repository, every risky
network group blocked, and the other options ready to uncomment. It never
overwrites an existing file. For every option, see
[`src/config.example.toml`](src/config.example.toml). A small config looks like this:

```toml
[project]
name = "my-app"

[project.vcs]
provider = "github"
url = "git@github.com:me/my-app.git"

[project.agents.claude.git]
name = "Your name (Claude Sandbox)"
email = "youremail@anthropic.com"

[smart.dev-kits.python]        # Python 3.13 and uv, nothing more
version = "3.13"
uv = "0.9.0"

[smart.safe-websearch]         # read-only access to curated docs sites
bundles = ["python-backend"]

[smart.networks]
tunnels = "deny"                  # ngrok, Cloudflare quick tunnels, localtunnel, serveo
request-catchers = "deny"         # webhook.site, requestbin, pipedream
oast = "deny"                     # out-of-band callbacks (oast.*, interact.sh)
paste-file-drops = "deny"         # pastebin, transfer.sh, file.io, 0x0.st...
chat-webhooks = "deny"            # Discord, Telegram bots
dns-over-https = "deny"           # DoH endpoints and public DNS resolvers
cloud-metadata-endpoint = "deny"  # 169.254.169.254, metadata.google.internal
host-internals = "deny"           # host.docker.internal, gateway.docker.internal
private-networks = "deny"         # private, CGNAT, loopback, link-local, NAT64
```

**3. Create the sandbox and start working**

```bash
chol settings > .claude/settings.json   # the safe Claude settings
chol create                             # builds the sandbox (one per enabled agent)
chol run                                # opens Claude Code inside it
```

That's it. Claude works in your project. Everything else is out of reach.

**Mistral Vibe too?** Enable it next to Claude:

```toml
[project.agents]
enabled = ["claude", "vibe"]   # the first is the default
```

```bash
chol create           # makes the missing sandbox, asks for your Mistral API key
chol run -a vibe      # opens Vibe in its own sandbox
```

Vibe reads your settings from the project's `.vibe/config.toml`. Chol only locks what
keeps the sandbox safe (no auto-approve, the protected files); `chol settings -a vibe` shows it.

## What you can add

| Feature | What it does |
|---|---|
| **Dev-kits** | Python (+ uv) or Node.js (+ npm), pinned versions, with only the network access they need. Your `.venv` and `node_modules` are never touched. |
| **Safe web search** | Let the agent read trusted docs sites, by topic or bundle, GET only. |
| **Network groups** | Block tunnels, paste sites, DNS over HTTPS, private networks… one line each. |
| **Skills** | Install Claude Code skills from GitHub, pinned to a commit if you want. |
| **Tools** | `gitleaks`, `pre-commit`, `osv-scanner`, `go`, pinned by digest. |
| **Memory import** | Already used Claude on this project? `chol import` brings its memory along. |

See [`src/config.example.toml`](src/config.example.toml) for every option.

## Everyday commands

`create`, `plan`, `apply` and `destroy` cover every sandbox of the project. The others
work on the default agent's sandbox; add `-a vibe` for Vibe's.

| Command | |
|---|---|
| `chol run` | Start working in the sandbox |
| `chol plan` | Show what changed in `chol.toml`, for every sandbox |
| `chol apply` | Apply those changes, with one confirmation |
| `chol log` | What the agent tried to reach, allowed or blocked |
| `chol verify` | Check the sandbox's walls from the host |
| `chol destroy` | Remove every sandbox (memory is backed up) |

## Learn more

The **[guide](docs/guide.md)** covers everything in detail: project setup, GitHub
tokens, agents, dev-kits, skills, Claude settings, the spoofing checks, and more.

> **Beta.** Chol is young and moving fast. Expect rough edges, and feel free to open an issue.

## License

[Apache License 2.0](LICENSE). If you redistribute Chol, keep the [NOTICE](NOTICE)
file. Forks may not use the name "Chol" in a way that suggests they are Chol or
endorsed by it.
