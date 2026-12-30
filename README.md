<p align="center">
  <img src="docs/assets/chol-logo.svg" alt="Chol logo" width="200">
</p>

<h1 align="center">Chol</h1>

<p align="center">
  <b>Think outside the box.</b><br>
  <b>Code inside it.</b>
</p>

<p align="center">
  Locked-down sandboxes for Claude Code and Mistral Vibe, defined in a single file.
</p>

---

*Chol* (חול) is Hebrew for **sand**, as in sandbox. It is also a name for the
**phoenix** in Jewish tradition, which suits a sandbox you can destroy and rebuild
without losing the agent's memory.

## Why Chol

An unsupervised agent can read your SSH keys, push to the wrong repo or leak your
code. Chol confines it to one project and the network access you allow, using
[Docker Sandboxes](https://docs.docker.com/ai/sandboxes/).

- 🔒 **Isolated from the host.** The agent runs in a microVM with its own kernel. Your project is the only host folder mounted.
- 🌐 **Default-deny network.** Only the hosts in your config are reachable. Known exfiltration routes (tunnels, webhook catchers, paste sites) can each be denied in one line.
- 🔑 **Credentials stay on the host.** API keys and GitHub tokens are never stored in the sandbox. Use a token scoped to the project's repository.
- 🛡️ **Spoof-proof rules.** Chol runs 25 checks on every network rule, catching homoglyphs, obfuscated IPs, path traversal and more.
- 📄 **Sandboxing as code.** `chol.toml` is versioned with your project. Preview network changes with `chol plan` and apply them with `chol apply`, as you would with Terraform.
- 🔁 **Disposable.** `chol destroy` backs up the agent's memory, and `chol create` restores it in a new sandbox.
- 🤖 **Claude Code and Mistral Vibe.** Use either or both from the same config. Each agent gets its own sandbox.
- 🚫 **Protected config.** Claude Code and Vibe are denied edits to `chol.toml` and their own settings. See the [current limits](docs/guide.md#agents-claude-code-and-mistral-vibe).

## Get started

**1. Install Chol** (once per machine)

```bash
git clone https://github.com/haroldcohen/chol.git
cd chol && ./install.sh
chol setup
```

Requirements: Docker Sandboxes (`sbx`, signed in), Docker with `buildx`, bash 4+ and Python 3.11+.

**2. Configure the sandbox**, from the root of your project:

```bash
chol init
```

This creates a `chol.toml` with your project's name and GitHub repository, and every
network group denied. It never overwrites an existing file. All options are documented
in [`src/config.example.toml`](src/config.example.toml).

A typical config:

```toml
[project]
name = "my-app"

[project.vcs]
provider = "github"
url = "git@github.com:me/my-app.git"

[project.agents.claude.git]
name = "Your name (Claude Sandbox)"
email = "youremail@anthropic.com"

[smart.dev-kits.python]        # Python 3.13 and uv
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

**3. Create the sandbox and start the agent**

```bash
mkdir -p .claude
chol settings > .claude/settings.json   # Chol's required and recommended Claude settings
chol create                             # one sandbox per enabled agent
chol run                                # starts Claude Code in its sandbox
```

### Using Mistral Vibe

Add Vibe to the enabled agents:

```toml
[project.agents]
enabled = ["claude", "vibe"]   # the first is the default
```

```bash
chol create           # creates the missing sandbox and asks for your Mistral API key
chol run -a vibe      # starts Vibe in its sandbox
```

Configure Vibe in the project's `.vibe/config.toml`. Chol only locks the settings the
sandbox relies on, such as auto-approve and protected files. To list them, run
`chol settings -a vibe`.

## Features

| Feature | Description |
|---|---|
| **Dev-kits** | Python (with uv) or Node.js (with npm), at the version you choose. Sandbox packages stay out of your `.venv` and `node_modules`. |
| **Safe web search** | Read-only access to curated documentation sites, by topic or bundle. |
| **Network groups** | Deny tunnels, paste sites, DNS over HTTPS, private networks and more, one line per group. |
| **Skills** | Claude Code skills installed from GitHub, optionally pinned to a commit. |
| **Tools** | `gitleaks`, `pre-commit`, `osv-scanner` and `go`, with images pinned by digest. |
| **Memory import** | `chol import` brings over the memory of a project you already use with Claude Code. |

## Commands

`create`, `plan`, `apply` and `destroy` act on every sandbox of the project. `run`, `log`
and `verify` act on the default agent's sandbox, or on Vibe's with `-a vibe`.

| Command | Description |
|---|---|
| `chol run` | Start the agent in its sandbox |
| `chol plan` | Preview the changes made in `chol.toml` |
| `chol apply` | Apply network and skill changes, after confirmation |
| `chol log` | List recent network requests, allowed or blocked |
| `chol verify` | Check the sandbox's isolation from the host |
| `chol destroy` | Back up the agents' memory and remove the sandboxes |

## Documentation

The **[guide](docs/guide.md)** covers project setup, GitHub tokens, agents, dev-kits,
skills, Claude settings and the spoofing checks.

> **Beta.** Chol is under active development and may introduce breaking changes. Bug
> reports and feedback are welcome in the [issues](https://github.com/haroldcohen/chol/issues).

## License

[Apache License 2.0](LICENSE). If you redistribute Chol, keep the [NOTICE](NOTICE)
file. Forks may not use the name "Chol" in a way that suggests they are Chol or
endorsed by it.
