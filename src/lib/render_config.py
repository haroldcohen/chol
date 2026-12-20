"""Read a chol config: merge it with the base, check it, and print its values.

The config file is required: it names the project ([project] name) and its
version control ([project.vcs] provider = "github" with a url, or "none"). The base
(lib/policy.base.toml, and the required Claude settings of share/claude-settings.toml)
is merged with it. A config can only add rules: base rules are never removed. The
merged result is rejected if:

- a denied host is also allowed (as a host or by an HTTP allow rule);
- an allowed IP or range lies inside a denied range;
- the same HTTP rule is both allowed and denied;
- the same Claude permission rule is in more than one of allow / ask / deny
  (required rules of share/claude-settings.toml included; a recommended rule in
  another list than a config rule is dropped instead);
- a Claude permission rule is forbidden by share/claude-settings.toml.

Variables in any string value (base and config) are replaced as plain text, never
evaluated: "$PROJECT" (project name) and, with provider "github", "$OWNER" and
"$REPO" (from [project.vcs] url). Using "$OWNER" or "$REPO" without them is rejected.

Usage (called by the chol commands):

    python3 -I lib/render_config.py name CONFIG_TOML
    python3 -I lib/render_config.py query KEY CONFIG_TOML [CONFIG_PATH_IN_PROJECT]
    python3 -I lib/render_config.py kit CONFIG_TOML KIT_DIR [CONFIG_PATH_IN_PROJECT]

CONFIG_PATH_IN_PROJECT is the config's path relative to the project root, when
it lives in the project: the agent is then denied editing it (Edit(./<path>)).

`name` prints the validated project name. The base is lib/policy.base.toml and
share/claude-settings.toml (required, recommended and forbidden Claude settings).
With provider "github", the GitHub network rules are generated. Tools named in
[project.tools] come from lib/tools.toml (the catalog).
Topics named in [smart.safe-websearch] come from the register
lib/smart_registers/safe_websearch/topics/ (one file per top-level topic):
each selected URL becomes GET and HEAD allow rules; an unknown topic, or a site
denied by a host or HTTP deny rule, is rejected. Bundles named there come from
lib/smart_registers/safe_websearch/bundles/ (one file per bundle) and stand for
the topics they include.
[smart.networks] denies groups of hosts and IP ranges by key (tunnels = "deny"),
from lib/smart_registers/networks/ (one file per key); an unknown key fails, and
every key left out is reported as a warning.
[smart.dev-kits] installs languages and their tools from lib/smart_registers/dev_kits/
(one file per language): [smart.dev-kits.python] version = "3.13" (required) and
uv = "0.9.0" (a component). Each version must match the register's format; the
chosen parts become image tools ($VERSION replaced as plain text, pinned by digest),
and a component adds the language's public registry rules (download only). An
unknown language, component or version fails.
[smart.agents.skills] lists skills by GitHub repository: owner.repo = [{ path = "skills/pdf",
commit = "<40 hex>" }] ("." = the repository root; commit optional, empty = the latest commit
of the default branch). chol plan / apply / create copy each to .claude/skills/<name>/ (name:
the folder's last segment, or the repo for "."); the agent is denied editing that folder
(Edit(./.claude/skills/<name>/**)). A skill can need packages: requires =
["dev-kits.python.uv"] (the dev-kit must be enabled), dependencies and overrides
("https://github.com/owner/repo@<commit>", "name @ https://github.com/...@<commit>" or
"name==version"): chol create installs them in the sandbox as one uv tool, with read-only
git fetch rules for their GitHub repositories; they are part of the build record.
`query` runs every check above, then prints one value list of the merged config, each entry followed by a NUL byte
(read in bash with `mapfile -d ''`; never evaluated):

    project              name=, agent= (--agent, else the first), agent_version=, agent_command= (what
                         chol run starts, "" = sbx run), agent_sbx= (what sbx create starts),
                         agent_secret= (the sbx secret chol create asks for, "" = none),
                         enabled= (one per agent), vcs_provider=, repo_url=, repo_slug=, git_name=,
                         git_email=
    allow-hosts          hosts and IP ranges to allow
    deny-hosts           hosts and IP ranges to deny
    http-rules           decision|host|METHOD|path (empty path = all paths)
    network-rules        all of the above: decision|host, decision|host|METHOD|path
    tools                name|kind|spec|command, dependencies first (kind: uv, go, image)
    networks-not-denied  key|description of the smart.networks keys left out
    env                  NAME=value sandbox variables of the chosen dev-kits (chol create)
    skills               name|owner/repo|path|commit of the [smart.agents.skills] ("" = root, latest)
    skill-packages       skill|role|value: how chol create installs the skills' packages with uv
                         (role: install, with, executables, override)
    build                what chol create fixes in the sandbox (tools, vcs, git identity, kit
                         templates), readable entries: a change needs a recreate
    claude-settings      the .claude/settings.json to write: required and recommended settings
                         (JSON, not NUL-separated)
    claude-required      the settings .claude/settings.json must contain (JSON), for the check
    claude-forbidden     [forbidden] of share/claude-settings.toml (JSON: keys, values), for the check

`kit` (called by chol create) writes the sbx kit into the existing, empty
KIT_DIR: <project>.yaml with the tool images pinned by digest (`docker buildx
imagetools inspect`), and <project>-context.md, from share/kit/.

Requires Python 3.11+ (tomllib). Standard library only.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import shlex
import subprocess
import sys
import tomllib
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import partial, reduce
from itertools import chain, product
from pathlib import Path, PurePosixPath
from typing import Any, Literal, TypeAlias, TypeVar

T = TypeVar("T")
Decision: TypeAlias = Literal["allow", "deny"]
Table: TypeAlias = Mapping[str, Any]
IpNetwork: TypeAlias = ipaddress.IPv4Network | ipaddress.IPv6Network

DECISIONS: tuple[Decision, ...] = ("allow", "deny")
PERMISSION_LISTS = ("allow", "ask", "deny")
METHOD_GROUPS: Mapping[str, tuple[str, ...]] = {
    "any": ("ANY",),
    "get": ("GET",),
    "head": ("HEAD",),
    "options": ("OPTIONS",),
    "delete": ("DELETE",),
    "put": ("PUT",),
    "post": ("POST",),
    "patch": ("PATCH",),
    "3p": ("PUT", "POST", "PATCH"),
    "3pd": ("PUT", "POST", "PATCH", "DELETE"),
}
WILDCARD_PREFIXES = ("**.", "*.")
HOSTNAME = re.compile(r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")
# Restricted on purpose: values end up in a bash script.
HTTP_PATH = re.compile(r"/[A-Za-z0-9._~*%+/-]*")
# Broadest IP ranges an allow rule may open.
MIN_ALLOW_PREFIX: Mapping[int, int] = {4: 8, 6: 16}
# "Tool(specifier)" or a specific MCP tool "mcp__server__tool".
PERMISSION_RULE = re.compile(r"(?P<tool>[A-Za-z][A-Za-z0-9_]*)(\((?P<spec>.*)\))?")
SPECIFIC_MCP_TOOL = re.compile(r"mcp__[A-Za-z0-9_-]+__[A-Za-z0-9_-]+")
CATCH_ALL_SPECIFIER = re.compile(r"[\s*:/.]*")

PROJECT_NAME = re.compile(r"[a-z0-9][a-z0-9._-]*")
PROJECT_VARIABLE = "$PROJECT"
REPOSITORY_VARIABLES = ("$OWNER", "$REPO")
GITHUB_REPOSITORY = (
    re.compile(r"git@github\.com:(?P<slug>[A-Za-z0-9-]+/[A-Za-z0-9._-]+?)(\.git)?"),
    re.compile(r"https://github\.com/(?P<slug>[A-Za-z0-9-]+/[A-Za-z0-9._-]+?)(\.git)?/?"),
)
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
MAX_GIT_NAME_LENGTH = 100
VCS_PROVIDERS = ("github", "none")

TOOL_NAME = re.compile(r"[a-z0-9][a-z0-9-]*")
IMAGE_REFERENCE = re.compile(r"[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)*:[A-Za-z0-9._-]+")
ABSOLUTE_PATH = re.compile(r"(/[A-Za-z0-9._-]+)+")
UV_TOOL_SPEC = re.compile(r"[A-Za-z0-9._-]+==[A-Za-z0-9._+!-]+")
GO_MODULE_VERSION = re.compile(r"[a-z0-9.-]+(/[A-Za-z0-9._-]+)+@v[0-9][A-Za-z0-9.+-]*")
IMAGE_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
# The config's path inside the project, as written into a Claude deny rule
CONFIG_PROJECT_PATH = re.compile(r"[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*")
TOOL_KEYS = ("image", "copy", "links", "uv_tool", "go_install", "requires", "command", "network")
# smart.safe-websearch: topics of the register of sites an agent may read
TOPIC_NAME = re.compile(r"[a-z0-9][a-z0-9-]*")
TOPIC_SEPARATOR = "::"
REGISTER_URL = re.compile(r"https://(?P<host>[A-Za-z0-9.-]+)(?P<path>/[^?#]*)?")
REGISTER_TOPIC_KEYS = ("description", "urls")
REGISTER_SITE_KEYS = ("url", "aliases")
SMART_METHODS = ("GET", "HEAD")
BUNDLE_KEYS = ("description", "includes")
SMART_REGISTERS = Path(__file__).resolve().parent / "smart_registers"
SAFE_WEBSEARCH = SMART_REGISTERS / "safe_websearch"
SAFE_WEBSEARCH_TOPICS = SAFE_WEBSEARCH / "topics"
SAFE_WEBSEARCH_BUNDLES = SAFE_WEBSEARCH / "bundles"
# smart.networks: groups of hosts and IP ranges to deny, by key
NETWORKS_REGISTER = SMART_REGISTERS / "networks"
NETWORK_GROUP_KEYS = ("description", "hosts", "ips")
NETWORK_DECISIONS = ("deny",)
KIT_BUILD_MARKER = "# @KIT:BUILD@"
KIT_DEV_KITS_MARKER = "<!-- @KIT:DEV-KITS@ -->"
KIT_LIFECYCLE_MARKER = "# @KIT:LIFECYCLE@"

DEV_KITS_REGISTER = SMART_REGISTERS / "dev_kits"
# Agents: what each agent needs beyond what its sbx kit already allows (one file per agent).
AGENTS_REGISTER = Path(__file__).resolve().parent / "agents"
AGENT_KEYS = ("description", "sbx-agent", "secret", "version", "min-version", "network")
# What sbx create starts: an sbx agent name or an image reference
SBX_AGENT = re.compile(r"[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?(@sha256:[0-9a-f]{64})?")
AGENT_VERSION = re.compile(r"[0-9]+(\.[0-9]+)*")
TOML_BARE_KEY = re.compile(r"[A-Za-z0-9_-]+")
DEFAULT_AGENTS = ("claude",)
VERSION_VARIABLE = "$VERSION"
DEV_KIT_VERSION = re.compile(r"[0-9]+(\.[0-9]+)*")
DEV_KIT_SAMPLE_VERSION = "0"
DEV_KIT_PART_KEYS = ("description", "image", "version", "copy", "links", "network", "env", "context", "mounts")
DEV_KIT_LANGUAGE_KEYS = (*DEV_KIT_PART_KEYS, "registry", "runtimes")
# A language with runtimes (javascript: node...) has no interpreter of its own: its table
# holds only these keys, and a config names one runtime.
DEV_KIT_RUNTIME_LANGUAGE_KEYS = ("description", "registry", "runtimes")
DEV_KIT_CONFIG_RUNTIME = "runtime"
DEV_KIT_CONFIG_VERSION = "version"
DEV_KIT_REQUIREMENT = re.compile(r"dev-kits\.(?P<language>[a-z0-9][a-z0-9-]*)\.(?P<component>[a-z0-9][a-z0-9-]*)")
MOVED_TOOLS: Mapping[str, str] = {
    "uv": '[smart.dev-kits.python] version = "3.X" and uv = "X.Y.Z"',
    "node": '[smart.dev-kits.javascript] runtime = "node" and version = "24"',
}
# A folder of the project replaced, in the sandbox only, by a sandbox-only folder: a relative
# path of plain names (no leading dot, so no "..", ".git" or absolute path).
MOUNT_PATH = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*")
MOUNTS_ROOT = "/home/agent/.chol-mounts"
ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")
ENV_VALUE = re.compile(r"[A-Za-z0-9._/:,@+=-]*")
# smart.agents.skills: skills copied from GitHub into the project's .claude/skills/ (chol plan, apply, create)
SKILL_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
GITHUB_OWNER = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}")
GITHUB_REPO = re.compile(r"[A-Za-z0-9._-]{1,100}")
SKILL_PATH = re.compile(r"[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*")
SKILL_ROOT = "."
GIT_COMMIT = re.compile(r"[0-9a-f]{40}")
SKILL_KEYS = ("path", "commit", "requires", "dependencies", "overrides")
# A skill's packages: "https://github.com/owner/repo@<commit>" (named after the repo),
# "name @ https://github.com/owner/repo@<commit>", or "name==version" (PyPI)
PACKAGE_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?"
GITHUB_PACKAGE = re.compile(
    rf"(?:(?P<name>{PACKAGE_NAME}) @ )?https://github\.com/(?P<owner>[A-Za-z0-9][A-Za-z0-9-]{{0,38}})/"
    r"(?P<repo>[A-Za-z0-9._-]{1,100})@(?P<commit>[0-9a-f]{40})"
)
PYPI_PACKAGE = re.compile(rf"(?P<name>{PACKAGE_NAME})==(?P<version>[A-Za-z0-9._+!-]+)")
# The dev-kit components that can install a skill's packages (only uv for now)
SKILL_INSTALLERS = ("dev-kits.python.uv",)
SKILLS_FOLDER = ".claude/skills"
# --- Functional helpers -------------------------------------------------------


def pipe(*funcs: Callable[..., Any]) -> Callable[..., Any]:
    """Provides with piped functional composition.

    :param funcs: A series of callables that will be executed from first to last when called.
    :return: A piped composite function.
    """
    return reduce(_compose, reversed(funcs))


def _compose(g: Callable[..., Any], f: Callable[..., Any]) -> Callable[..., Any]:  # pylint: disable=invalid-name
    """Provides with a composite function where the result of f will be passed to g."""

    def h(*args: Any) -> Any:  # pylint: disable=invalid-name
        return g(f(*args))

    return h


def unique(items: Iterable[T]) -> tuple[T, ...]:
    """Items without duplicates, first occurrence order kept."""
    return tuple(dict.fromkeys(items))


def flatten(groups: Iterable[Iterable[T]]) -> tuple[T, ...]:
    """Concatenate groups into one tuple."""
    return tuple(chain.from_iterable(groups))


# --- Domain types -------------------------------------------------------------


@dataclass(frozen=True)
class Problem:
    """Something wrong in a config file or in the merged config."""

    source: str
    location: str
    message: str

    def __str__(self) -> str:
        return f"{self.source}: {self.location}: {self.message}"


Problems: TypeAlias = tuple[Problem, ...]


@dataclass(frozen=True)
class Context:
    """Where a value comes from, for problem messages."""

    source: str
    location: str

    def at(self, key: str | int) -> Context:
        """The context of a child key or list index."""
        if isinstance(key, int):
            return Context(self.source, f"{self.location}[{key}]")
        return Context(self.source, f"{self.location}.{key}" if self.location else key)

    def problem(self, message: str) -> Problems:
        """A single problem at this location."""
        return (Problem(self.source, self.location or "(root)", message),)


@dataclass(frozen=True)
class HttpRule:
    """One sbx HTTP rule: a decision for one method (and optional path) on a host."""

    decision: Decision
    host: str
    method: str
    path: str | None


@dataclass(frozen=True)
class NetworkPolicy:
    """Network rules, as given to sbx."""

    allow_hosts: tuple[str, ...] = ()
    deny_hosts: tuple[str, ...] = ()
    allow_networks: tuple[str, ...] = ()
    deny_networks: tuple[str, ...] = ()
    http_rules: tuple[HttpRule, ...] = ()


@dataclass(frozen=True)
class ClaudePermissions:
    """Claude Code permission rules, as merged into .claude/settings.json."""

    allow: tuple[str, ...] = ()
    ask: tuple[str, ...] = ()
    deny: tuple[str, ...] = ()


@dataclass(frozen=True)
class Repository:
    """The project's GitHub repository."""

    url: str
    slug: str


@dataclass(frozen=True)
class ProjectSettings:
    """Single-valued project settings: a later file overrides an earlier one."""

    vcs_provider: str | None = None
    repository: Repository | None = None
    git_name: str | None = None
    git_email: str | None = None


@dataclass(frozen=True)
class SandboxConfig:
    """Everything a config file can add."""

    network: NetworkPolicy = NetworkPolicy()
    claude: ClaudePermissions = ClaudePermissions()
    project: ProjectSettings = ProjectSettings()
    tools: tuple[str, ...] = ()
    websearch_topics: tuple[str, ...] = ()
    websearch_bundles: tuple[str, ...] = ()
    denied_networks: tuple[str, ...] = ()
    dev_kits: tuple[DevKitChoice, ...] = ()
    agents: tuple[str, ...] = ()
    agent_versions: tuple[tuple[str, str], ...] = ()
    skills: tuple[Skill, ...] = ()


@dataclass(frozen=True)
class Skill:
    """A [smart.agents.skills] entry: a folder of a GitHub repository ("" = the root), at a
    commit ("" = the latest commit of the default branch)."""

    name: str
    repo: str
    path: str
    commit: str = ""
    requires: tuple[str, ...] = ()
    dependencies: tuple[SkillPackage, ...] = ()
    overrides: tuple[SkillPackage, ...] = ()


@dataclass(frozen=True)
class SkillPackage:
    """A package a skill needs: its name, the requirement given to uv, its GitHub repository ("" for PyPI)."""

    name: str
    spec: str
    repo: str = ""


@dataclass(frozen=True)
class Agent:
    """An agent of the agents register: the rules it needs beyond its sbx kit's, and for an
    agent Chol installs itself, the tested version (the default) and the oldest it accepts."""

    name: str
    description: str
    network: NetworkPolicy
    version: str = ""
    min_version: str = ""
    sbx_agent: str = ""
    secret: str = ""


@dataclass(frozen=True)
class DevKitChoice:
    """A [smart.dev-kits] value: a language's version (component "", with its runtime if the
    language has runtimes) or a component's."""

    language: str
    component: str
    version: str
    runtime: str = ""


@dataclass(frozen=True)
class Site:
    """One register URL: the hosts it allows and its path (None: the whole host)."""

    topic: tuple[str, ...]
    url: str
    hosts: tuple[str, ...]
    path: str | None


Register: TypeAlias = tuple[Site, ...]


@dataclass(frozen=True)
class Bundle:
    """A named set of register topics."""

    name: str
    includes: tuple[str, ...]


@dataclass(frozen=True)
class Websearch:
    """The safe-websearch register: its sites, and its bundles of topics."""

    sites: Register = ()
    bundles: tuple[Bundle, ...] = ()


@dataclass(frozen=True)
class NetworkGroup:
    """A smart.networks key: the hosts and IP ranges it denies."""

    name: str
    description: str
    hosts: tuple[str, ...]
    networks: tuple[str, ...]


@dataclass(frozen=True)
class DevKitPart:
    """A language's interpreter or one of its components: how to install it, $VERSION not yet replaced."""

    name: str
    description: str
    install: Table
    version: re.Pattern[str]
    network: NetworkPolicy
    env: tuple[tuple[str, str], ...]
    context: tuple[str, ...]
    mounts: tuple[str, ...] = ()


@dataclass(frozen=True)
class DevKit:
    """A smart.dev-kits language: its interpreter (or its runtimes, one chosen by the config),
    its components and its public registry."""

    language: str
    interpreter: DevKitPart | None
    components: Mapping[str, DevKitPart]
    registry: NetworkPolicy
    runtimes: Mapping[str, DevKitPart] = field(default_factory=dict)


@dataclass(frozen=True)
class SmartRegisters:
    """Every register the [smart] options read."""

    websearch: Websearch = Websearch()
    networks: tuple[NetworkGroup, ...] = ()
    dev_kits: tuple[DevKit, ...] = ()


@dataclass(frozen=True)
class Parsed:
    """A parsed fragment: the config it yields and the problems found."""

    config: SandboxConfig
    problems: Problems


# --- Merging (pure) -----------------------------------------------------------


def merge_network(first: NetworkPolicy, second: NetworkPolicy) -> NetworkPolicy:
    """Union of two network policies, duplicates removed, first's order kept."""
    return NetworkPolicy(
        allow_hosts=unique(chain(first.allow_hosts, second.allow_hosts)),
        deny_hosts=unique(chain(first.deny_hosts, second.deny_hosts)),
        allow_networks=unique(chain(first.allow_networks, second.allow_networks)),
        deny_networks=unique(chain(first.deny_networks, second.deny_networks)),
        http_rules=unique(chain(first.http_rules, second.http_rules)),
    )


def merge_claude(first: ClaudePermissions, second: ClaudePermissions) -> ClaudePermissions:
    """Union of two permission sets, duplicates removed, first's order kept."""
    return ClaudePermissions(
        allow=unique(chain(first.allow, second.allow)),
        ask=unique(chain(first.ask, second.ask)),
        deny=unique(chain(first.deny, second.deny)),
    )


def merge_project(first: ProjectSettings, second: ProjectSettings) -> ProjectSettings:
    """Each value of second, when set, replaces the one of first."""
    return ProjectSettings(
        vcs_provider=second.vcs_provider or first.vcs_provider,
        repository=second.repository or first.repository,
        git_name=second.git_name or first.git_name,
        git_email=second.git_email or first.git_email,
    )


def merge_parsed(first: Parsed, second: Parsed) -> Parsed:
    """Union of the configs, concatenation of the problems."""
    config = SandboxConfig(
        network=merge_network(first.config.network, second.config.network),
        claude=merge_claude(first.config.claude, second.config.claude),
        project=merge_project(first.config.project, second.config.project),
        tools=unique(chain(first.config.tools, second.config.tools)),
        websearch_topics=unique(chain(first.config.websearch_topics, second.config.websearch_topics)),
        websearch_bundles=unique(chain(first.config.websearch_bundles, second.config.websearch_bundles)),
        denied_networks=unique(chain(first.config.denied_networks, second.config.denied_networks)),
        dev_kits=unique(chain(first.config.dev_kits, second.config.dev_kits)),
        agents=unique(chain(first.config.agents, second.config.agents)),
        agent_versions=unique(chain(first.config.agent_versions, second.config.agent_versions)),
        skills=unique(chain(first.config.skills, second.config.skills)),
    )
    return Parsed(config, first.problems + second.problems)


def combine(parts: Iterable[Parsed]) -> Parsed:
    """Merge parsed fragments into one."""
    return reduce(merge_parsed, parts, Parsed(SandboxConfig(), ()))


def only_problems(problems: Problems) -> Parsed:
    """A fragment that adds no rule, only problems."""
    return Parsed(SandboxConfig(), problems)


def with_network(policy: NetworkPolicy, problems: Problems) -> Parsed:
    """A fragment that adds network rules."""
    return Parsed(SandboxConfig(network=policy), problems)


# --- Generic structure checks (pure) ------------------------------------------


def unknown_keys(table: Table, allowed: Iterable[str], context: Context) -> Problems:
    """One problem per key of table that is not in allowed."""
    accepted = frozenset(allowed)
    return flatten(context.at(key).problem("unknown key") for key in table if key not in accepted)


def child_table(table: Table, key: str, context: Context) -> tuple[Table, Problems]:
    """The sub-table at key (empty if absent), or a problem if it is not a table."""
    value = table.get(key, {})
    if isinstance(value, Mapping):
        return value, ()
    return {}, context.at(key).problem("must be a table")


def child_list(table: Table, key: str, context: Context) -> tuple[Sequence[Any], Problems]:
    """The list at key (empty if absent), or a problem if it is not a list."""
    value = table.get(key, [])
    if isinstance(value, list):
        return value, ()
    return [], context.at(key).problem("must be a list")


def strings_of(values: Sequence[Any]) -> tuple[str, ...]:
    """The string values of a list (others are reported separately)."""
    return tuple(value for value in values if isinstance(value, str))


def string_problems(values: Sequence[Any], context: Context) -> Problems:
    """One problem per value that is not a string."""
    return flatten(context.at(i).problem("must be a string") for i, v in enumerate(values) if not isinstance(v, str))


# --- Host values (pure) -------------------------------------------------------


def host_name(host: str) -> str:
    """The host without its port."""
    return host.partition(":")[0]


def is_ip_address(value: str) -> bool:
    """Whether value parses as an IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def port_problems(host: str, context: Context) -> Problems:
    """A problem if host has an invalid port."""
    _, separator, port = host.partition(":")
    if not separator or (port.isdigit() and 1 <= int(port) <= 65535):
        return ()
    return context.problem(f"invalid port in {host!r}")


def name_problems(name: str, wildcard_allowed: bool, context: Context) -> Problems:
    """Problems with a host name, wildcard prefix included."""
    prefix = next((p for p in WILDCARD_PREFIXES if name.startswith(p)), "")
    if is_ip_address(name):
        return context.problem(f"IP addresses go in [policy.network.ip], not in host rules: {name!r}")
    if prefix and not wildcard_allowed:
        return context.problem(f"wildcards are not accepted in allow rules: {name!r}")
    if HOSTNAME.fullmatch(name[len(prefix) :]):
        return ()
    return context.problem(f"not a valid host name: {name!r}")


def host_problems(value: Any, wildcard_allowed: bool, context: Context) -> Problems:
    """Problems with a "host" or "host:port" value."""
    if not isinstance(value, str):
        return context.problem("must be a string")
    return name_problems(host_name(value), wildcard_allowed, context) + port_problems(value, context)


def path_problems(value: Any, context: Context) -> Problems:
    """Problems with an HTTP path pattern."""
    if not isinstance(value, str):
        return context.problem("must be a string")
    if not HTTP_PATH.fullmatch(value):
        return context.problem(f"invalid path {value!r}: must start with '/', letters, digits and ._~*%+/- only")
    if "//" in value or "/./" in value or "/../" in value or value.endswith(("/.", "/..")):
        return context.problem(f"path {value!r} is not canonical")
    return ()


# --- IP values (pure) ---------------------------------------------------------


def parse_network(value: str) -> IpNetwork | None:
    """The IP network for an address or CIDR range, or None if invalid."""
    try:
        return ipaddress.ip_network(value, strict=True)
    except ValueError:
        return None


def network_problems(value: Any, decision: Decision, context: Context) -> Problems:
    """Problems with an IP address or CIDR range (allow ranges must not be too broad)."""
    if not isinstance(value, str):
        return context.problem("must be a string")
    network = parse_network(value)
    if network is None:
        return context.problem(f"invalid IP address or range {value!r}")
    minimum = MIN_ALLOW_PREFIX[network.version]
    if decision == "allow" and network.prefixlen < minimum:
        return context.problem(f"allow range {value!r} is too broad (at most /{minimum} for IPv{network.version})")
    return ()


# --- Network sections (pure) --------------------------------------------------


def parse_hosts(section: Table, context: Context) -> Parsed:
    """[policy.network.hosts]: allow (explicit hosts) and deny (wildcards allowed)."""
    allow, allow_problems = child_list(section, "allow", context)
    deny, deny_problems = child_list(section, "deny", context)
    problems = (
        unknown_keys(section, DECISIONS, context)
        + allow_problems
        + deny_problems
        + flatten(host_problems(v, False, context.at("allow").at(i)) for i, v in enumerate(allow))
        + flatten(host_problems(v, True, context.at("deny").at(i)) for i, v in enumerate(deny))
    )
    policy = NetworkPolicy(
        allow_hosts=tuple(v.lower() for v in strings_of(allow)),
        deny_hosts=tuple(v.lower() for v in strings_of(deny)),
    )
    return with_network(policy, problems)


def http_entry_problems(entry: Any, decision: Decision, context: Context) -> Problems:
    """Problems with one { host, path? } entry."""
    if not isinstance(entry, Mapping):
        return context.problem('must be a table like { host = "...", path = "..." }')
    if "host" not in entry:
        return context.problem("missing host")
    return (
        unknown_keys(entry, ("host", "path"), context)
        + host_problems(entry["host"], decision == "deny", context.at("host"))
        + (path_problems(entry["path"], context.at("path")) if "path" in entry else ())
    )


@dataclass(frozen=True)
class HttpEntry:
    """One { host, path? } entry of a method key, with its problems."""

    methods: tuple[str, ...]
    value: Any
    problems: Problems


def http_entries(section: Table, decision: Decision, context: Context) -> tuple[HttpEntry, ...]:
    """Every entry of every method key, checked."""
    return tuple(
        HttpEntry(METHOD_GROUPS[key], entry, http_entry_problems(entry, decision, context.at(key).at(index)))
        for key in METHOD_GROUPS
        for index, entry in enumerate(child_list(section, key, context)[0])
    )


def http_rules_of(entry: Mapping[str, Any], decision: Decision, methods: tuple[str, ...]) -> tuple[HttpRule, ...]:
    """The sbx HTTP rules of a valid entry, one per method."""
    path = entry.get("path")
    host = str(entry["host"]).lower()
    return tuple(HttpRule(decision, host, method, path if isinstance(path, str) else None) for method in methods)


def parse_http_decision(section: Table, decision: Decision, context: Context) -> Parsed:
    """[policy.network.http.rules.<decision>]: method key -> list of entries."""
    entries = http_entries(section, decision, context)
    rules = flatten(http_rules_of(e.value, decision, e.methods) for e in entries if not e.problems)
    problems = (
        unknown_keys(section, METHOD_GROUPS, context)
        + flatten(child_list(section, key, context)[1] for key in METHOD_GROUPS)
        + flatten(e.problems for e in entries)
    )
    return with_network(NetworkPolicy(http_rules=rules), problems)


def parse_ip(section: Table, context: Context) -> Parsed:
    """[policy.network.ip]: allow and deny, IP addresses and CIDR ranges."""
    lists = {decision: child_list(section, decision, context) for decision in DECISIONS}
    value_problems = flatten(
        network_problems(value, decision, context.at(decision).at(index))
        for decision in DECISIONS
        for index, value in enumerate(lists[decision][0])
    )
    valid = {
        decision: tuple(
            str(parse_network(v))
            for i, v in enumerate(lists[decision][0])
            if not network_problems(v, decision, context.at(decision).at(i))
        )
        for decision in DECISIONS
    }
    problems = unknown_keys(section, DECISIONS, context) + flatten(lists[d][1] for d in DECISIONS) + value_problems
    return with_network(NetworkPolicy(allow_networks=valid["allow"], deny_networks=valid["deny"]), problems)


def parse_network_section(network: Table, context: Context) -> Parsed:
    """[policy.network]: hosts, http.rules.{allow,deny}, ip."""
    hosts, hosts_problems = child_table(network, "hosts", context)
    http, http_problems = child_table(network, "http", context)
    rules, rules_problems = child_table(http, "rules", context.at("http"))
    ip, ip_problems = child_table(network, "ip", context)
    rules_ctx = context.at("http").at("rules")
    decisions = tuple((decision, *child_table(rules, decision, rules_ctx)) for decision in DECISIONS)
    structure = only_problems(
        unknown_keys(network, ("hosts", "http", "ip"), context)
        + hosts_problems
        + http_problems
        + unknown_keys(http, ("rules",), context.at("http"))
        + rules_problems
        + unknown_keys(rules, DECISIONS, rules_ctx)
        + ip_problems
        + flatten(problems for _, _, problems in decisions)
    )
    return combine(
        (
            structure,
            parse_hosts(hosts, context.at("hosts")),
            *(parse_http_decision(table, decision, rules_ctx.at(decision)) for decision, table, _ in decisions),
            parse_ip(ip, context.at("ip")),
        )
    )


# --- Claude permissions (pure) ------------------------------------------------


def allow_rule_problems(rule: str, context: Context) -> Problems:
    """An allow rule must name a specific scope: no bare tool, no catch-all specifier."""
    if rule.startswith("mcp__"):
        if SPECIFIC_MCP_TOOL.fullmatch(rule):
            return ()
        return context.problem(f"allow rule {rule!r} must name one MCP tool (mcp__server__tool), no wildcard")
    match = PERMISSION_RULE.fullmatch(rule)
    if match is None:
        return context.problem(f"not a permission rule: {rule!r}")
    specifier = match.group("spec")
    if specifier is None:
        return context.problem(f"allow rule {rule!r} is too broad: name a scope, e.g. {rule}(git status:*)")
    if CATCH_ALL_SPECIFIER.fullmatch(specifier):
        return context.problem(f"allow rule {rule!r} is too broad: catch-all specifier")
    return ()


def rule_problems(rule: str, list_name: str, context: Context) -> Problems:
    """Problems with one permission rule of the given list."""
    if not rule.strip():
        return context.problem("empty rule")
    return allow_rule_problems(rule, context) if list_name == "allow" else ()


def parse_claude(permissions: Table, context: Context) -> Parsed:
    """[project.agents.claude.permissions]: allow, ask, deny lists of rules."""
    lists = {name: child_list(permissions, name, context) for name in PERMISSION_LISTS}
    problems = (
        unknown_keys(permissions, PERMISSION_LISTS, context)
        + flatten(lists[name][1] for name in PERMISSION_LISTS)
        + flatten(string_problems(lists[name][0], context.at(name)) for name in PERMISSION_LISTS)
        + flatten(
            rule_problems(rule, name, context.at(name).at(index))
            for name in PERMISSION_LISTS
            for index, rule in enumerate(lists[name][0])
            if isinstance(rule, str)
        )
    )
    claude = ClaudePermissions(**{name: strings_of(lists[name][0]) for name in PERMISSION_LISTS})
    return Parsed(SandboxConfig(claude=claude), problems)


def repository_of(url: str) -> Repository | None:
    """The repository for a GitHub SSH or HTTPS URL, or None if not one."""
    matches = (pattern.fullmatch(url) for pattern in GITHUB_REPOSITORY)
    match = next((m for m in matches if m is not None), None)
    return Repository(url, match.group("slug")) if match else None


def parse_vcs(section: Table, context: Context) -> Parsed:
    """[project.vcs]: provider ("github" needs a url, "none" takes none)."""
    if not section:
        return only_problems(())
    provider, url = section.get("provider"), section.get("url")
    structure = unknown_keys(section, ("provider", "url"), context)
    if provider not in VCS_PROVIDERS:
        return only_problems(structure + context.at("provider").problem(f"must be one of {', '.join(VCS_PROVIDERS)}"))
    if provider == "none":
        url_problems = context.at("url").problem('only applies to provider "github"') if url is not None else ()
        return Parsed(SandboxConfig(project=ProjectSettings(vcs_provider="none")), structure + url_problems)
    repository = repository_of(url) if isinstance(url, str) else None
    if repository is None:
        message = "must be a GitHub URL: git@github.com:owner/repo.git or https://github.com/owner/repo"
        settings = ProjectSettings(vcs_provider="github")
        return Parsed(SandboxConfig(project=settings), structure + context.at("url").problem(message))
    settings = ProjectSettings(vcs_provider="github", repository=repository)
    return Parsed(SandboxConfig(project=settings), structure)


def git_name_problems(value: Any, context: Context) -> Problems:
    """A git user name: printable, single line, not too long."""
    if not isinstance(value, str) or not value.strip():
        return context.problem("must be a non-empty string")
    if not value.isprintable() or len(value) > MAX_GIT_NAME_LENGTH:
        return context.problem(f"must be printable and at most {MAX_GIT_NAME_LENGTH} characters")
    return ()


def git_email_problems(value: Any, context: Context) -> Problems:
    """A git user email."""
    if isinstance(value, str) and len(value) <= 254 and EMAIL.fullmatch(value):
        return ()
    return context.problem(f"not a valid email: {value!r}")


def parse_agent_git(section: Table, context: Context) -> Parsed:
    """[project.agents.claude.git]: name and email of the agent's commits."""
    name, email = section.get("name"), section.get("email")
    problems = (
        unknown_keys(section, ("name", "email"), context)
        + (git_name_problems(name, context.at("name")) if name is not None else ())
        + (git_email_problems(email, context.at("email")) if email is not None else ())
    )
    settings = ProjectSettings(
        git_name=name if isinstance(name, str) and not git_name_problems(name, context) else None,
        git_email=email if isinstance(email, str) and not git_email_problems(email, context) else None,
    )
    return Parsed(SandboxConfig(project=settings), problems)


def parse_tools_request(section: Table, context: Context) -> Parsed:
    """[project.tools]: install = list of tool names (checked against the catalog later)."""
    names, list_problems = child_list(section, "install", context)
    name_problems_ = flatten(
        context.at("install").at(i).problem(f"invalid tool name {v!r}")
        for i, v in enumerate(names)
        if not (isinstance(v, str) and TOOL_NAME.fullmatch(v))
    )
    valid = tuple(v for v in names if isinstance(v, str) and TOOL_NAME.fullmatch(v))
    problems = unknown_keys(section, ("install",), context) + list_problems + name_problems_
    return Parsed(SandboxConfig(tools=valid), problems)


def topic_problems(value: Any, context: Context) -> Problems:
    """A topic: "name" or "name::sub::...", each name lowercase letters, digits and '-'."""
    if isinstance(value, str) and all(TOPIC_NAME.fullmatch(name) for name in value.split(TOPIC_SEPARATOR)):
        return ()
    return context.problem(f"invalid topic {value!r}: names of lowercase letters, digits and '-', joined by '::'")


def bundle_name_problems(value: Any, context: Context) -> Problems:
    """A bundle name: lowercase letters, digits and '-'."""
    if isinstance(value, str) and TOPIC_NAME.fullmatch(value):
        return ()
    return context.problem(f"invalid bundle {value!r}: lowercase letters, digits and '-'")


def checked_names(
    table: Table, key: str, problems_of: Callable[[Any, Context], Problems], context: Context
) -> tuple[tuple[str, ...], Problems]:
    """The valid names of a list, and the problems of the list and of its values."""
    values, list_problems = child_list(table, key, context)
    value_problems_ = tuple(problems_of(v, context.at(key).at(i)) for i, v in enumerate(values))
    valid = tuple(v for v, problems in zip(values, value_problems_) if not problems)
    return valid, list_problems + flatten(value_problems_)


def network_key_problems(key: str, value: Any, context: Context) -> Problems:
    """One [smart.networks] entry: a valid key name, and "deny"."""
    return (
        context.problem(f"invalid key {key!r}: lowercase letters, digits and '-'") if not TOPIC_NAME.fullmatch(key) else ()
    ) + (
        context.problem(f'must be "deny" (got {value!r}): leave the key out to keep the hosts reachable')
        if value not in NETWORK_DECISIONS
        else ()
    )


def parse_smart_networks(networks: Table, context: Context) -> Parsed:
    """[smart.networks]: key = "deny" (keys checked against the register later)."""
    problems = tuple(network_key_problems(key, value, context.at(key)) for key, value in networks.items())
    denied = tuple(key for (key, _), key_problems in zip(networks.items(), problems) if not key_problems)
    return Parsed(SandboxConfig(denied_networks=denied), flatten(problems))


def dev_kit_choice_problems(value: Any, context: Context) -> Problems:
    """A version given in [smart.dev-kits]: digits and dots only."""
    if isinstance(value, str) and DEV_KIT_VERSION.fullmatch(value):
        return ()
    return context.problem(f"invalid version {value!r}: digits and dots, like \"3.13\" or \"0.9.0\"")


def dev_kit_runtime_problems(value: Any, context: Context) -> Problems:
    """runtime = "<name>": a register runtime name (checked against the register later)."""
    if isinstance(value, str) and TOOL_NAME.fullmatch(value):
        return ()
    return context.problem(f"invalid runtime {value!r}: lowercase letters, digits and '-', like \"node\"")


def parse_dev_kit_language(language: str, table: Any, context: Context) -> Parsed:
    """[smart.dev-kits.<language>]: version = "X.Y" (required), runtime = "<name>" (for a
    language with runtimes), <component> = "version"."""
    if not TOOL_NAME.fullmatch(language):
        return only_problems(context.problem(f"invalid language {language!r}: lowercase letters, digits and '-'"))
    if not isinstance(table, Mapping):
        return only_problems(context.problem("must be a table"))
    runtime_problems = (
        dev_kit_runtime_problems(table[DEV_KIT_CONFIG_RUNTIME], context.at(DEV_KIT_CONFIG_RUNTIME))
        if DEV_KIT_CONFIG_RUNTIME in table
        else ()
    )
    runtime = table.get(DEV_KIT_CONFIG_RUNTIME, "") if not runtime_problems else ""
    versions = {key: value for key, value in table.items() if key != DEV_KIT_CONFIG_RUNTIME}
    key_problems = tuple(
        context.at(key).problem(f"invalid component {key!r}: lowercase letters, digits and '-'")
        if not TOOL_NAME.fullmatch(key)
        else dev_kit_choice_problems(value, context.at(key))
        for key, value in versions.items()
    )
    choices = tuple(
        DevKitChoice(language, "", value, runtime) if key == DEV_KIT_CONFIG_VERSION else DevKitChoice(language, key, value)
        for (key, value), problems in zip(versions.items(), key_problems)
        if not problems and not (key == DEV_KIT_CONFIG_VERSION and runtime_problems)
    )
    missing = (
        context.at(DEV_KIT_CONFIG_VERSION).problem(f"required: the {language} version")
        if DEV_KIT_CONFIG_VERSION not in table
        else ()
    )
    return Parsed(SandboxConfig(dev_kits=choices), runtime_problems + flatten(key_problems) + missing)


def parse_smart_dev_kits(dev_kits: Table, context: Context) -> Parsed:
    """[smart.dev-kits]: one table per language (checked against the register later)."""
    return combine(parse_dev_kit_language(language, table, context.at(language)) for language, table in dev_kits.items())


def package_of(value: Any, context: Context) -> tuple[SkillPackage | None, Problems]:
    """A skill package: a GitHub repository at a full commit (optionally named), or a PyPI pin."""
    github = GITHUB_PACKAGE.fullmatch(value) if isinstance(value, str) else None
    if github and github["repo"] not in (".", ".."):
        name = github["name"] or github["repo"]
        url = f"git+https://github.com/{github['owner']}/{github['repo']}@{github['commit']}"
        spec = f"{github['name']} @ {url}" if github["name"] else url
        return SkillPackage(name, spec, f"{github['owner']}/{github['repo']}"), ()
    pypi = PYPI_PACKAGE.fullmatch(value) if isinstance(value, str) else None
    if pypi:
        return SkillPackage(pypi["name"], value), ()
    return None, context.problem(
        f'invalid package {value!r}: "https://github.com/owner/repo@<full commit id>", '
        '"name @ https://github.com/owner/repo@<full commit id>" or "name==version"'
    )


def packages_of(entry: Table, key: str, context: Context) -> tuple[tuple[SkillPackage, ...], Problems]:
    """The packages of a skill's dependencies or overrides list."""
    values, list_problems = child_list(entry, key, context)
    results = tuple(package_of(value, context.at(key).at(i)) for i, value in enumerate(values))
    names = tuple(package.name.lower() for package, _ in results if package)
    duplicates = flatten(
        context.at(key).problem(f"package {name!r} listed twice") for name in unique(n for n in names if names.count(n) > 1)
    )
    return tuple(package for package, _ in results if package), list_problems + flatten(p for _, p in results) + duplicates


def skill_requires_problems(requires: Sequence[Any], dependencies: Sequence[SkillPackage], context: Context) -> Problems:
    """requires: the dev-kit component that installs the packages (only dev-kits.python.uv for now)."""
    supported = " or ".join(f'"{name}"' for name in SKILL_INSTALLERS)
    unsupported = flatten(
        context.at(i).problem(f"unsupported {value!r}: {supported} (installs the dependencies)")
        for i, value in enumerate(requires)
        if value not in SKILL_INSTALLERS
    )
    missing = (
        context.problem(f"required with dependencies: [{supported}]")
        if dependencies and not any(value in SKILL_INSTALLERS for value in requires)
        else ()
    )
    return unsupported + missing


def skill_of(owner: str, repo: str, entry: Any, context: Context) -> tuple[Skill | None, Problems]:
    """One entry of owner.repo = [...]: path = "a/b/skill-dir" (named skill-dir) or "." (the
    default: named after the repo), commit = "<40 hex>" (optional, "" = the latest commit), and
    for a skill that needs packages: requires = ["dev-kits.python.uv"], dependencies, overrides."""
    if not isinstance(entry, Mapping):
        return None, context.problem('must be a table: { path = "skills/pdf", commit = "" }')
    keys = unknown_keys(entry, SKILL_KEYS, context)
    path, commit = entry.get("path", SKILL_ROOT), entry.get("commit", "")
    if commit != "" and not (isinstance(commit, str) and GIT_COMMIT.fullmatch(commit)):
        keys += context.at("commit").problem(
            f'invalid commit {commit!r}: the full commit id (40 lowercase hex characters), or "" for the latest'
        )
    requires, requires_problems = child_list(entry, "requires", context)
    dependencies, dependency_problems = packages_of(entry, "dependencies", context)
    overrides, override_problems = packages_of(entry, "overrides", context)
    keys += (
        requires_problems
        + dependency_problems
        + override_problems
        + skill_requires_problems(requires, dependencies, context.at("requires"))
        + (context.at("overrides").problem("only with dependencies") if overrides and not dependencies else ())
    )
    if keys:
        return None, keys
    context = context.at("path")
    root = path == SKILL_ROOT
    if not root and not (
        isinstance(path, str) and SKILL_PATH.fullmatch(path) and not any(part in (".", "..") for part in path.split("/"))
    ):
        return None, context.problem(
            f'invalid path {path!r}: the folder holding SKILL.md, like "skills/pdf" ("." = the repository root), no ..'
        )
    name = repo if root else path.rsplit("/", 1)[-1]
    if not SKILL_NAME.fullmatch(name):
        return None, context.problem(
            f"skill name {name!r} (the folder's last segment): lowercase letters, digits and '-', 64 at most"
        )
    return Skill(name, f"{owner}/{repo}", "" if root else path, commit, tuple(requires), dependencies, overrides), ()


def parse_skill_repo(owner: str, repo: str, paths: Any, context: Context) -> tuple[tuple[Skill, ...], Problems]:
    """owner.repo = [{ path = "path/skill-dir", commit = "" }, ...]."""
    if not GITHUB_REPO.fullmatch(repo) or repo in (".", ".."):
        return (), context.problem(f"invalid GitHub repository name {repo!r}")
    if not isinstance(paths, list) or not paths:
        return (), context.problem('must be a list of skills, like [{ path = "skills/pdf", commit = "" }]')
    results = tuple(skill_of(owner, repo, path, context.at(i)) for i, path in enumerate(paths))
    return tuple(skill for skill, _ in results if skill), flatten(problems for _, problems in results)


def parse_skill_owner(owner: str, repos: Any, context: Context) -> tuple[tuple[Skill, ...], Problems]:
    """owner = { repo = [...], ... } (written owner.repo = [...])."""
    if not GITHUB_OWNER.fullmatch(owner):
        return (), context.problem(f"invalid GitHub owner {owner!r}")
    if not isinstance(repos, Mapping):
        return (), context.problem('must be written owner.repo = [{ path = "skills/pdf", commit = "" }]')
    results = tuple(parse_skill_repo(owner, repo, paths, context.at(repo)) for repo, paths in repos.items())
    return flatten(skills for skills, _ in results), flatten(problems for _, problems in results)


def duplicate_skill_problems(skills: tuple[Skill, ...], context: Context) -> Problems:
    """Two skills must not land in the same .claude/skills/<name>/ folder, nor install the
    same uv tool (named after their first dependency)."""
    names = tuple(skill.name for skill in skills)
    tools = tuple(skill.dependencies[0].name.lower() for skill in skills if skill.dependencies)
    return flatten(
        context.problem(f"two skills named {name!r} (.claude/skills/{name}/): keep one")
        for name in unique(n for n in names if names.count(n) > 1)
    ) + flatten(
        context.problem(f"two skills whose first dependency is {name!r} (one uv tool each): reorder one")
        for name in unique(n for n in tools if tools.count(n) > 1)
    )


def skill_network(skills: Iterable[Skill]) -> NetworkPolicy:
    """Git fetch (read only) on github.com for the repositories of the skills' packages."""
    repos = unique(package.repo for skill in skills for package in (*skill.dependencies, *skill.overrides) if package.repo)
    endpoints = (("GET", "info/refs"), ("POST", "git-upload-pack"))
    return NetworkPolicy(
        http_rules=tuple(
            HttpRule("allow", "github.com:443", method, f"{prefix}/{endpoint}")
            for repo in repos
            for prefix in (f"/{repo}.git", f"/{repo}")
            for method, endpoint in endpoints
        )
    )


def parse_smart_agents(agents: Table, context: Context) -> Parsed:
    """[smart.agents]: skills, owner.repo = [{ path, commit }, ...]. Each skill goes to
    .claude/skills/<name>/, which the agent is denied editing."""
    table, table_problems = child_table(agents, "skills", context)
    skills_ctx = context.at("skills")
    results = tuple(parse_skill_owner(owner, repos, skills_ctx.at(owner)) for owner, repos in table.items())
    skills = flatten(found for found, _ in results)
    problems = (
        unknown_keys(agents, ("skills",), context)
        + table_problems
        + flatten(found_problems for _, found_problems in results)
        + duplicate_skill_problems(skills, skills_ctx)
    )
    if problems or not skills:
        return only_problems(problems)
    guard = ClaudePermissions(deny=tuple(f"Edit(./{SKILLS_FOLDER}/{skill.name}/**)" for skill in skills))
    return Parsed(SandboxConfig(skills=skills, claude=guard, network=skill_network(skills)), ())


def parse_smart(smart: Table, context: Context) -> Parsed:
    """[smart]: safe-websearch.topics and .bundles, networks, dev-kits (checked against the registers later), agents."""
    agents, agents_problems = child_table(smart, "agents", context)
    agents_parsed = parse_smart_agents(agents, context.at("agents"))
    dev_kits, dev_kits_problems = child_table(smart, "dev-kits", context)
    dev_kits_parsed = parse_smart_dev_kits(dev_kits, context.at("dev-kits"))
    networks, networks_problems = child_table(smart, "networks", context)
    networks_parsed = parse_smart_networks(networks, context.at("networks"))
    websearch, websearch_problems = child_table(smart, "safe-websearch", context)
    websearch_ctx = context.at("safe-websearch")
    topics, topic_list_problems = checked_names(websearch, "topics", topic_problems, websearch_ctx)
    bundles, bundle_list_problems = checked_names(websearch, "bundles", bundle_name_problems, websearch_ctx)
    problems = (
        unknown_keys(smart, ("safe-websearch", "networks", "dev-kits", "agents"), context)
        + agents_problems
        + agents_parsed.problems
        + dev_kits_problems
        + dev_kits_parsed.problems
        + networks_problems
        + networks_parsed.problems
        + websearch_problems
        + unknown_keys(websearch, ("topics", "bundles"), websearch_ctx)
        + topic_list_problems
        + bundle_list_problems
    )
    config = SandboxConfig(
        websearch_topics=topics,
        websearch_bundles=bundles,
        denied_networks=networks_parsed.config.denied_networks,
        dev_kits=dev_kits_parsed.config.dev_kits,
        skills=agents_parsed.config.skills,
        claude=agents_parsed.config.claude,
        network=agents_parsed.config.network,
    )
    return Parsed(config, problems)


def identity_without_vcs(vcs: Table, claude: Table, context: Context) -> Problems:
    """A git identity makes no sense without version control."""
    if vcs.get("provider") == "none" and "git" in claude:
        return context.at("git").problem('no git identity with [project.vcs] provider = "none": remove it')
    return ()


def parse_agents_enabled(agents: Table, context: Context) -> Parsed:
    """[project.agents] enabled = ["claude"]: the agents of the sandbox (checked against the register later)."""
    if "enabled" not in agents:
        return Parsed(SandboxConfig(), ())
    names, list_problems = child_list(agents, "enabled", context)
    name_problems = flatten(
        context.at("enabled").at(i).problem(f"invalid agent {name!r}: lowercase letters, digits and '-'")
        for i, name in enumerate(names)
        if not isinstance(name, str) or not TOOL_NAME.fullmatch(name)
    )
    empty = context.at("enabled").problem("at least one agent") if not names and not list_problems else ()
    problems = list_problems + name_problems + empty
    return Parsed(SandboxConfig(agents=() if problems else tuple(unique(names))), problems)


def parse_agent_versions(agents: Table, context: Context) -> Parsed:
    """[project.agents.<agent>] version = "x.y.z", for every agent table but claude's (checked
    against the register later: the agent must be one Chol installs, at a version it accepts)."""
    names = tuple(key for key in agents if key not in ("enabled", "claude"))
    tables = tuple((name, *child_table(agents, name, context)) for name in names)
    problems = flatten(
        (
            *(context.at(name).problem(f"invalid agent {name!r}: lowercase letters, digits and '-'")
              for name in names if not TOOL_NAME.fullmatch(name)),
            *(table_problems for _, _, table_problems in tables),
            *(unknown_keys(table, ("version",), context.at(name)) for name, table, _ in tables),
            *(context.at(name).at("version").problem("must be a version: digits and dots, like \"3.2.7\"")
              for name, table, _ in tables
              if "version" in table
              and not (isinstance(table["version"], str) and AGENT_VERSION.fullmatch(table["version"]))),
        )
    )
    versions = tuple((name, table["version"]) for name, table, _ in tables if "version" in table)
    return Parsed(SandboxConfig(agent_versions=() if problems else versions), problems)


def parse_project(project: Table, context: Context) -> Parsed:
    """[project]: name (read separately), git.repository, agents.enabled, agents.claude.{git,permissions}."""
    vcs, vcs_problems = child_table(project, "vcs", context)
    tools, tools_problems = child_table(project, "tools", context)
    agents, agents_problems = child_table(project, "agents", context)
    claude, claude_problems = child_table(agents, "claude", context.at("agents"))
    claude_ctx = context.at("agents").at("claude")
    agent_git, agent_git_problems = child_table(claude, "git", claude_ctx)
    permissions, permissions_problems = child_table(claude, "permissions", claude_ctx)
    structure = only_problems(
        unknown_keys(project, ("name", "vcs", "agents", "tools"), context)
        + vcs_problems
        + tools_problems
        + identity_without_vcs(vcs, claude, claude_ctx)
        + agents_problems
        + claude_problems
        + unknown_keys(claude, ("git", "permissions"), claude_ctx)
        + agent_git_problems
        + permissions_problems
    )
    return combine(
        (
            structure,
            parse_vcs(vcs, context.at("vcs")),
            parse_tools_request(tools, context.at("tools")),
            parse_agents_enabled(agents, context.at("agents")),
            parse_agent_versions(agents, context.at("agents")),
            parse_agent_git(agent_git, claude_ctx.at("git")),
            parse_claude(permissions, claude_ctx.at("permissions")),
        )
    )


# --- Project name and $PROJECT (pure) -----------------------------------------


def project_name_of(source: str, document: Table) -> tuple[str | None, Problems]:
    """The validated [project] name of a config document."""
    context = Context(source, "project.name")
    project = document.get("project", {})
    name = project.get("name") if isinstance(project, Mapping) else None
    if name is None:
        return None, context.problem("required: the project name (no longer a command-line argument)")
    if not isinstance(name, str) or not PROJECT_NAME.fullmatch(name):
        return None, context.problem(f"invalid {name!r}: lowercase letters, digits, '.', '_' or '-'")
    return name, ()


def replace_variable(text: str, variable: tuple[str, str]) -> str:
    """text with one variable replaced by its value."""
    token, value = variable
    return text.replace(token, value)


def substituted(variables: Mapping[str, str], value: Any) -> Any:
    """value with every variable replaced in every string, as plain text."""
    if isinstance(value, str):
        return reduce(replace_variable, variables.items(), value)
    if isinstance(value, Mapping):
        return {key: substituted(variables, item) for key, item in value.items()}
    if isinstance(value, list):
        return [substituted(variables, item) for item in value]
    return value


def contains_text(value: Any, token: str) -> bool:
    """Whether any string in value contains token."""
    if isinstance(value, str):
        return token in value
    if isinstance(value, Mapping):
        return any(contains_text(item, token) for item in value.values())
    if isinstance(value, list):
        return any(contains_text(item, token) for item in value)
    return False


def repository_variables(document: Table) -> Mapping[str, str]:
    """$OWNER and $REPO from a config's GitHub url (empty without provider "github")."""
    project = document.get("project", {})
    vcs = project.get("vcs", {}) if isinstance(project, Mapping) else {}
    if not isinstance(vcs, Mapping) or vcs.get("provider") != "github" or not isinstance(vcs.get("url"), str):
        return {}
    repository = repository_of(vcs["url"])
    if repository is None:
        return {}
    owner, _, repo = repository.slug.partition("/")
    return {"$OWNER": owner, "$REPO": repo}


def undefined_variable_problems(source: str, document: Table, variables: Mapping[str, str]) -> Problems:
    """$OWNER / $REPO used where no GitHub repository defines them."""
    return flatten(
        Context(source, token).problem('used, but only defined with [project.vcs] provider = "github" and a url')
        for token in REPOSITORY_VARIABLES
        if token not in variables and contains_text(document, token)
    )


# --- Documents (pure) ---------------------------------------------------------


def parse_toml_document(source: str, document: Table) -> Parsed:
    """Parse a whole TOML config (base or user config)."""
    root = Context(source, "")
    policy, policy_problems = child_table(document, "policy", root)
    network, network_problems_ = child_table(policy, "network", root.at("policy"))
    project, project_problems = child_table(document, "project", root)
    smart, smart_problems = child_table(document, "smart", root)
    structure = only_problems(
        unknown_keys(document, ("policy", "project", "smart"), root)
        + smart_problems
        + policy_problems
        + unknown_keys(policy, ("network",), root.at("policy"))
        + network_problems_
        + project_problems
    )
    return combine(
        (
            structure,
            parse_network_section(network, root.at("policy").at("network")),
            parse_project(project, root.at("project")),
            parse_smart(smart, root.at("smart")),
        )
    )


def permission_list(table: Table, name: str) -> tuple[str, ...]:
    """The string rules of one permission list (empty if absent or not a list)."""
    values = table.get(name, [])
    return strings_of(values) if isinstance(values, list) else ()


def claude_permissions_of(settings: Table) -> ClaudePermissions:
    """The permission lists of a parsed .claude/settings.json."""
    permissions = settings.get("permissions", {})
    table = permissions if isinstance(permissions, Mapping) else {}
    return ClaudePermissions(*(permission_list(table, name) for name in PERMISSION_LISTS))


# --- Tool catalog (pure) -----------------------------------------------------


@dataclass(frozen=True)
class CopyStep:
    """A path copied from a tool image into the kit."""

    source: str
    target: str


@dataclass(frozen=True)
class LinkStep:
    """A symbolic link created in the kit (COPY follows a symlink given as a single file)."""

    target: str
    link: str


@dataclass(frozen=True)
class Tool:
    """One catalog entry and how to install it."""

    name: str
    image: str | None = None
    copies: tuple[CopyStep, ...] = ()
    links: tuple[LinkStep, ...] = ()
    uv_tool: str | None = None
    go_install: str | None = None
    command: str | None = None
    requires: tuple[str, ...] = ()
    network: NetworkPolicy = NetworkPolicy()


Catalog: TypeAlias = Mapping[str, Tool]


def pattern_problems(value: Any, pattern: re.Pattern[str], what: str, context: Context) -> Problems:
    """A problem unless value is a string fully matching pattern."""
    if isinstance(value, str) and pattern.fullmatch(value):
        return ()
    return context.problem(f"invalid {what}: {value!r}")


def copy_step_problems(entry: Any, context: Context) -> Problems:
    """A { from = "/abs", to = "/abs" } entry."""
    if not isinstance(entry, Mapping):
        return context.problem('must be a table like { from = "/path", to = "/path" }')
    return (
        unknown_keys(entry, ("from", "to"), context)
        + pattern_problems(entry.get("from"), ABSOLUTE_PATH, "absolute path", context.at("from"))
        + pattern_problems(entry.get("to"), ABSOLUTE_PATH, "absolute path", context.at("to"))
    )


def clean_absolute_path_problems(value: Any, context: Context) -> Problems:
    """An absolute path with no "." or ".." segment (it ends up in a RUN line of the kit)."""
    problems = pattern_problems(value, ABSOLUTE_PATH, "absolute path", context)
    if problems:
        return problems
    if any(segment in (".", "..") for segment in value.split("/")):
        return context.problem(f"no . or .. segment allowed: {value!r}")
    return ()


def link_step_problems(entry: Any, context: Context) -> Problems:
    """A { target = "/abs", to = "/abs" } entry."""
    if not isinstance(entry, Mapping):
        return context.problem('must be a table like { target = "/path", to = "/path" }')
    return (
        unknown_keys(entry, ("target", "to"), context)
        + clean_absolute_path_problems(entry.get("target"), context.at("target"))
        + clean_absolute_path_problems(entry.get("to"), context.at("to"))
    )


def install_method_problems(entry: Table, context: Context) -> Problems:
    """Exactly one install method, each with valid values."""
    methods = tuple(key for key in ("image", "uv_tool", "go_install") if key in entry)
    if len(methods) != 1:
        return context.problem("needs exactly one of image (+ copy), uv_tool, go_install")
    if methods == ("image",):
        copies, copies_problems = child_list(entry, "copy", context)
        links, links_problems = child_list(entry, "links", context)
        return (
            pattern_problems(entry["image"], IMAGE_REFERENCE, "image (registry/name:tag)", context.at("image"))
            + copies_problems
            + (context.at("copy").problem("image tools need at least one copy step") if not copies else ())
            + flatten(copy_step_problems(c, context.at("copy").at(i)) for i, c in enumerate(copies))
            + links_problems
            + flatten(link_step_problems(link, context.at("links").at(i)) for i, link in enumerate(links))
        )
    if "copy" in entry or "links" in entry:
        return context.problem("copy and links only apply to image tools")
    if methods == ("uv_tool",):
        return pattern_problems(entry["uv_tool"], UV_TOOL_SPEC, "uv tool spec (name==version)", context.at("uv_tool"))
    return pattern_problems(entry["go_install"], GO_MODULE_VERSION, "go module@vX.Y.Z", context.at("go_install"))


def tool_entry_problems(name: str, entry: Any, context: Context) -> Problems:
    """Problems with one [tools.<name>] entry."""
    if not TOOL_NAME.fullmatch(name):
        return context.problem(f"invalid tool name {name!r}")
    if not isinstance(entry, Mapping):
        return context.problem("must be a table")
    requires, requires_problems = child_list(entry, "requires", context)
    return (
        unknown_keys(entry, TOOL_KEYS, context)
        + install_method_problems(entry, context)
        + requires_problems
        + flatten(
            ()
            if isinstance(r, str) and DEV_KIT_REQUIREMENT.fullmatch(r)
            else pattern_problems(r, TOOL_NAME, 'tool name or "dev-kits.<language>.<component>"', context.at("requires").at(i))
            for i, r in enumerate(requires)
        )
        + (
            pattern_problems(entry["command"], TOOL_NAME, "command", context.at("command"))
            if "command" in entry
            else ()
        )
    )


def tool_of(name: str, entry: Table, network: NetworkPolicy) -> Tool:
    """A Tool from a valid catalog entry."""
    copies = tuple(CopyStep(c["from"], c["to"]) for c in entry.get("copy", ()))
    links = tuple(LinkStep(link["target"], link["to"]) for link in entry.get("links", ()))
    return Tool(
        name=name,
        image=entry.get("image"),
        copies=copies,
        links=links,
        uv_tool=entry.get("uv_tool"),
        go_install=entry.get("go_install"),
        command=entry.get("command"),
        requires=tuple(entry.get("requires", ())),
        network=network,
    )


def parse_tool(name: str, entry: Any, context: Context) -> tuple[Catalog, Problems]:
    """One catalog entry, its network rules checked like a config's allow rules."""
    problems = tool_entry_problems(name, entry, context)
    if problems or not isinstance(entry, Mapping):
        return {}, problems
    network_table, network_problems_ = child_table(entry, "network", context)
    network = parse_http_decision(network_table, "allow", context.at("network"))
    all_problems = network_problems_ + network.problems
    return ({name: tool_of(name, entry, network.config.network)} if not all_problems else {}), all_problems


def missing_requirement_problems(catalog: Catalog, source: str) -> Problems:
    """Every `requires` entry must name a tool of the catalog."""
    return flatten(
        Context(source, f"tools.{tool.name}.requires").problem(f"unknown tool {required!r}")
        for tool in catalog.values()
        for required in tool.requires
        if required not in catalog and not DEV_KIT_REQUIREMENT.fullmatch(required)
    )


def merge_catalogs(first: Catalog, second: Catalog) -> Catalog:
    """Both catalogs' entries (names are unique in a TOML table)."""
    return {**first, **second}


def parse_catalog(source: str, document: Table) -> tuple[Catalog, Problems]:
    """The whole catalog file."""
    root = Context(source, "")
    tools, tools_problems = child_table(document, "tools", root)
    entries = tuple(parse_tool(name, entry, root.at("tools").at(name)) for name, entry in tools.items())
    catalog: Catalog = reduce(merge_catalogs, (c for c, _ in entries), {})
    problems = (
        unknown_keys(document, ("tools",), root)
        + tools_problems
        + flatten(p for _, p in entries)
        + missing_requirement_problems(catalog, source)
    )
    return catalog, problems


def with_requirements(catalog: Catalog, name: str, seen: frozenset[str] = frozenset()) -> tuple[str, ...]:
    """name preceded by everything it requires, dependencies first (cycles cut)."""
    if name in seen or name not in catalog:
        return ()
    required = flatten(with_requirements(catalog, r, seen | {name}) for r in catalog[name].requires)
    return (*required, name)


def resolved_tools(catalog: Catalog, requested: Iterable[str]) -> tuple[Tool, ...]:
    """The requested tools and their requirements, each once, dependencies first."""
    names = unique(flatten(with_requirements(catalog, name) for name in requested))
    return tuple(catalog[name] for name in names)


def tool_network(tools: Iterable[Tool]) -> NetworkPolicy:
    """Union of the network rules the tools need."""
    return reduce(merge_network, (tool.network for tool in tools), NetworkPolicy())


def repository_rules(repository: Repository) -> NetworkPolicy:
    """Git smart HTTP on github.com for the project's repository only (fetch and push)."""
    prefixes = (f"/{repository.slug}.git", f"/{repository.slug}")
    endpoints = (("GET", "info/refs"), ("POST", "git-upload-pack"), ("POST", "git-receive-pack"))
    return NetworkPolicy(
        http_rules=tuple(
            HttpRule("allow", "github.com:443", method, f"{prefix}/{endpoint}")
            for prefix in prefixes
            for method, endpoint in endpoints
        )
    )


def github_rules(repository: Repository) -> NetworkPolicy:
    """GitHub access for provider "github": git fetch/push for the repository, no API DELETE.

    api.github.com is NOT allowed host-wide: a host-level allow would override every
    narrower rule. Grant API access with HTTP allow rules in the config instead.
    """
    return merge_network(
        NetworkPolicy(http_rules=(HttpRule("deny", "api.github.com", "DELETE", "/**"),)),
        repository_rules(repository),
    )


def with_vcs(parsed: Parsed) -> Parsed:
    """Add the GitHub rules when the provider is "github" (nothing for "none")."""
    project = parsed.config.project
    if project.vcs_provider != "github" or project.repository is None:
        return parsed
    network = merge_network(github_rules(project.repository), parsed.config.network)
    return Parsed(replace(parsed.config, network=network), parsed.problems)


def with_tools(catalog: Catalog, parsed: Parsed) -> Parsed:
    """Reject unknown tools and add the network rules of the requested ones."""
    unknown = flatten(
        Context("merged config", "project.tools.install").problem(
            f"{name!r} is now a dev-kit: use {MOVED_TOOLS[name]}"
            if name in MOVED_TOOLS
            else f"unknown tool {name!r} (see lib/tools.toml)"
        )
        for name in parsed.config.tools
        if name not in catalog
    )
    network = merge_network(parsed.config.network, tool_network(resolved_tools(catalog, parsed.config.tools)))
    return Parsed(replace(parsed.config, network=network), parsed.problems + unknown)


# --- smart.safe-websearch register (pure) -------------------------------------


def register_path_of(path: str | None) -> str | None:
    """The rule path of a URL path: None for the whole host, trailing '/' dropped."""
    trimmed = (path or "").rstrip("/")
    return trimmed or None


def site_url_problems(url: Any, context: Context) -> Problems:
    """A register URL: https, a host name, an optional literal path, nothing else."""
    if not isinstance(url, str):
        return context.problem("must be a string")
    match = REGISTER_URL.fullmatch(url)
    if match is None:
        return context.problem(f"invalid {url!r}: https://host[/path] only (no port, userinfo, query or fragment)")
    path = register_path_of(match.group("path"))
    return (
        name_problems(match.group("host").lower(), False, context)
        + (path_problems(path, context) if path else ())
        + (context.problem(f"no wildcard in a register path: {url!r}") if path and "*" in path else ())
    )


def alias_problems(aliases: Any, context: Context) -> Problems:
    """aliases: a list of explicit host names."""
    if not isinstance(aliases, list):
        return context.problem("must be a list")
    return flatten(
        name_problems(alias.lower(), False, context.at(i)) if isinstance(alias, str) else context.at(i).problem("must be a string")
        for i, alias in enumerate(aliases)
    )


def site_problems(entry: Any, context: Context) -> Problems:
    """Problems with one { url, aliases? } entry."""
    if not isinstance(entry, Mapping):
        return context.problem('must be a table like { url = "https://..." }')
    if "url" not in entry:
        return context.problem("missing url")
    return (
        unknown_keys(entry, REGISTER_SITE_KEYS, context)
        + site_url_problems(entry["url"], context.at("url"))
        + (alias_problems(entry["aliases"], context.at("aliases")) if "aliases" in entry else ())
    )


def site_of(topic: tuple[str, ...], entry: Mapping[str, Any]) -> Site:
    """The Site of a valid entry."""
    match = REGISTER_URL.fullmatch(entry["url"])
    assert match is not None  # checked by site_problems
    hosts = unique((match.group("host").lower(), *(alias.lower() for alias in entry.get("aliases", ()))))
    return Site(topic, entry["url"], hosts, register_path_of(match.group("path")))


def topic_sites(table: Table, topic: tuple[str, ...], context: Context) -> tuple[Register, Problems]:
    """The sites of a leaf topic (description and urls)."""
    urls, list_problems = child_list(table, "urls", context)
    description = table.get("description")
    mixed = flatten(
        context.at(key).problem("a topic holds either urls or subtopic tables")
        for key, value in table.items()
        if isinstance(value, Mapping)
    )
    problems = (
        mixed
        + unknown_keys({k: v for k, v in table.items() if not isinstance(v, Mapping)}, REGISTER_TOPIC_KEYS, context)
        + list_problems
        + (context.at("description").problem("must be a string") if description is not None and not isinstance(description, str) else ())
        + (context.at("urls").problem("a topic needs at least one url") if not urls and not list_problems else ())
        + flatten(site_problems(entry, context.at("urls").at(i)) for i, entry in enumerate(urls))
    )
    sites = tuple(site_of(topic, e) for i, e in enumerate(urls) if not site_problems(e, context.at("urls").at(i)))
    return sites, problems


def register_node(table: Table, topic: tuple[str, ...], context: Context) -> tuple[Register, Problems]:
    """A topic table: either a leaf with urls, or subtopic tables only (the root is never a leaf)."""
    if topic and "urls" in table:
        return topic_sites(table, topic, context)
    subtopics = tuple((key, value) for key, value in table.items() if isinstance(value, Mapping))
    structure = flatten(
        context.at(key).problem("a topic holds either urls or subtopic tables")
        for key, value in table.items()
        if not isinstance(value, Mapping)
    ) + flatten(
        context.at(key).problem("invalid topic name: lowercase letters, digits and '-'")
        for key, _ in subtopics
        if not TOPIC_NAME.fullmatch(key)
    ) + (context.problem("empty topic") if not subtopics else ())
    children = tuple(register_node(value, (*topic, key), context.at(key)) for key, value in subtopics)
    return flatten(sites for sites, _ in children), structure + flatten(problems for _, problems in children)


def parse_register(source: str, document: Table) -> tuple[Register, Problems]:
    """The sites of a register document, and its problems."""
    return register_node(document, (), Context(source, ""))


def parse_topic_file(source: str, topic: str, document: Table) -> tuple[Register, Problems]:
    """A register file: holds the one top-level topic its file name gives."""
    others = tuple(key for key in document if key != topic)
    misplaced = flatten(
        Context(source, key).problem(f"a register file holds only its own topic {topic!r}: move {key!r} to {key}.toml")
        for key in others
    )
    missing = Context(source, "").problem(f"no [{topic}] topic in its file") if topic not in document else ()
    sites, problems = parse_register(source, {key: value for key, value in document.items() if key == topic})
    return sites, misplaced + missing + (problems if topic in document else ())


def combine_registers(parts: Iterable[tuple[Register, Problems]]) -> tuple[Register, Problems]:
    """The sites and problems of several register files."""
    collected = tuple(parts)
    return flatten(sites for sites, _ in collected), flatten(problems for _, problems in collected)


def include_problems(sites: Register, value: Any, context: Context) -> Problems:
    """A bundle include: a valid topic name, known to the register."""
    return topic_problems(value, context) or (
        context.problem(f"unknown topic {value!r}") if not selected_sites(sites, value) else ()
    )


def parse_bundle_file(source: str, name: str, document: Table, sites: Register) -> tuple[tuple[Bundle, ...], Problems]:
    """A bundle file: holds [bundles.<its file name>], with a description and the topics it includes."""
    context = Context(source, "")
    bundles, bundles_problems = child_table(document, "bundles", context)
    bundles_ctx = context.at("bundles")
    table, table_problems = child_table(bundles, name, bundles_ctx)
    table_ctx = bundles_ctx.at(name)
    includes, include_list_problems = checked_names(table, "includes", partial(include_problems, sites), table_ctx)
    description = table.get("description")
    problems = (
        bundle_name_problems(name, context)
        + unknown_keys(document, ("bundles",), context)
        + bundles_problems
        + flatten(
            bundles_ctx.at(key).problem(f"a bundle file holds only its own bundle {name!r}: move {key!r} to {key}.toml")
            for key in bundles
            if key != name
        )
        + (bundles_ctx.problem(f"no [bundles.{name}] in its file") if name not in bundles and not bundles_problems else ())
        + table_problems
        + unknown_keys(table, BUNDLE_KEYS, table_ctx)
        + (table_ctx.at("description").problem("must be a string") if description is not None and not isinstance(description, str) else ())
        + (table_ctx.at("includes").problem("a bundle needs at least one topic") if name in bundles and not table.get("includes") and not include_list_problems else ())
        + include_list_problems
    )
    return ((Bundle(name, includes),) if not problems else ()), problems


def selected_sites(register: Register, topic: str) -> Register:
    """The sites of a topic and of all its subtopics."""
    path = tuple(topic.split(TOPIC_SEPARATOR))
    return tuple(site for site in register if site.topic[: len(path)] == path)


def site_rules(site: Site) -> tuple[HttpRule, ...]:
    """GET and HEAD allow rules for a site: its path and below, or the whole host."""
    paths = (None,) if site.path is None else (site.path, f"{site.path}/**")
    return tuple(
        HttpRule("allow", f"{host}:443", method, path) for host in site.hosts for method in SMART_METHODS for path in paths
    )


def site_conflicts(site: Site, policy: NetworkPolicy) -> Problems:
    """A site must not be denied, neither by a host deny rule nor by the same HTTP deny rule."""
    location = f"smart.safe-websearch {TOPIC_SEPARATOR.join(site.topic)} {site.url}"
    denied_rules = frozenset(http_rule_key(rule) for rule in policy.http_rules if rule.decision == "deny")
    by_host = tuple(
        Problem("merged config", location, f"{host!r} is denied by hosts.deny {pattern!r}")
        for host, pattern in product(site.hosts, policy.deny_hosts)
        if denies_host(pattern, host)
    )
    by_rule = tuple(
        Problem("merged config", location, f"{rule.method} {rule.host} {rule.path or '(all paths)'} is denied by an HTTP rule")
        for rule in site_rules(site)
        if http_rule_key(rule) in denied_rules
    )
    return by_host + by_rule


def without_covered_paths(rules: Iterable[HttpRule]) -> tuple[HttpRule, ...]:
    """Rules minus path rules whose host and method are already allowed on every path."""
    collected = tuple(rules)
    whole = frozenset((rule.host, rule.method) for rule in collected if rule.path is None)
    return tuple(rule for rule in collected if rule.path is None or (rule.host, rule.method) not in whole)


def parse_network_group_file(source: str, name: str, document: Table) -> tuple[tuple[NetworkGroup, ...], Problems]:
    """A networks register file: holds [networks.<its file name>], with hosts and IP ranges to deny."""
    context = Context(source, "")
    groups, groups_problems = child_table(document, "networks", context)
    groups_ctx = context.at("networks")
    table, table_problems = child_table(groups, name, groups_ctx)
    table_ctx = groups_ctx.at(name)
    hosts, host_list_problems = child_list(table, "hosts", table_ctx)
    ips, ip_list_problems = child_list(table, "ips", table_ctx)
    description = table.get("description")
    problems = (
        (context.problem(f"invalid key {name!r}: lowercase letters, digits and '-'") if not TOPIC_NAME.fullmatch(name) else ())
        + unknown_keys(document, ("networks",), context)
        + groups_problems
        + flatten(
            groups_ctx.at(key).problem(f"a networks file holds only its own key {name!r}: move {key!r} to {key}.toml")
            for key in groups
            if key != name
        )
        + (groups_ctx.problem(f"no [networks.{name}] in its file") if name not in groups and not groups_problems else ())
        + table_problems
        + unknown_keys(table, NETWORK_GROUP_KEYS, table_ctx)
        + (table_ctx.at("description").problem("must be a string") if not isinstance(description, str) and name in groups else ())
        + host_list_problems
        + ip_list_problems
        + flatten(host_problems(v, True, table_ctx.at("hosts").at(i)) for i, v in enumerate(hosts))
        + flatten(network_problems(v, "deny", table_ctx.at("ips").at(i)) for i, v in enumerate(ips))
        + (table_ctx.problem("a key needs at least one host or IP range") if name in groups and not hosts and not ips else ())
    )
    if problems:
        return (), problems
    group = NetworkGroup(name, description, tuple(v.lower() for v in hosts), tuple(str(parse_network(v)) for v in ips))
    return (group,), ()


def with_networks(groups: tuple[NetworkGroup, ...], parsed: Parsed) -> Parsed:
    """Add the deny rules of every [smart.networks] key set to "deny"; unknown keys fail."""
    known = {group.name: group for group in groups}
    keys = parsed.config.denied_networks
    unknown = flatten(
        Context("merged config", f"smart.networks.{key}").problem(f"unknown key {key!r} (see lib/smart_registers/networks/)")
        for key in keys
        if key not in known
    )
    denied = tuple(known[key] for key in keys if key in known)
    policy = NetworkPolicy(
        deny_hosts=flatten(group.hosts for group in denied), deny_networks=flatten(group.networks for group in denied)
    )
    return Parsed(replace(parsed.config, network=merge_network(parsed.config.network, policy)), parsed.problems + unknown)


def networks_not_denied(groups: tuple[NetworkGroup, ...], config: SandboxConfig) -> tuple[NetworkGroup, ...]:
    """The register keys a config leaves reachable."""
    return tuple(group for group in groups if group.name not in config.denied_networks)


def with_smart(websearch: Websearch, parsed: Parsed) -> Parsed:
    """Add the GET/HEAD rules of the selected topics and bundles; unknown ones and conflicts fail."""
    register = websearch.sites
    known_bundles = {bundle.name: bundle for bundle in websearch.bundles}
    selected = parsed.config.websearch_bundles
    unknown_bundles = flatten(
        Context("merged config", "smart.safe-websearch.bundles").problem(f"unknown bundle {name!r} (see lib/smart_registers/safe_websearch/bundles/)")
        for name in selected
        if name not in known_bundles
    )
    unknown = flatten(
        Context("merged config", "smart.safe-websearch.topics").problem(f"unknown topic {topic!r} (see lib/smart_registers/safe_websearch/topics/)")
        for topic in parsed.config.websearch_topics
        if not selected_sites(register, topic)
    ) + unknown_bundles
    bundle_topics = flatten(known_bundles[name].includes for name in selected if name in known_bundles)
    topics = unique(chain(parsed.config.websearch_topics, bundle_topics))
    sites = unique(flatten(selected_sites(register, topic) for topic in topics))
    conflicts = flatten(site_conflicts(site, parsed.config.network) for site in sites)
    allowed = flatten(site_rules(site) for site in sites if not site_conflicts(site, parsed.config.network))
    network = merge_network(parsed.config.network, NetworkPolicy(http_rules=without_covered_paths(allowed)))
    return Parsed(replace(parsed.config, network=network), parsed.problems + unknown + conflicts)


# --- smart.dev-kits register (pure) -------------------------------------------


def dev_kit_install(entry: Table) -> Table:
    """The install keys of a register part (image, copy, links)."""
    return {key: entry[key] for key in ("image", "copy", "links") if key in entry}


def version_pattern_problems(value: Any, context: Context) -> Problems:
    """The accepted version format: a regex string."""
    if not isinstance(value, str):
        return context.problem("required: the accepted version format (a regex string)")
    try:
        re.compile(value)
    except re.error as error:
        return context.problem(f"invalid regex {value!r}: {error}")
    return ()


def env_problems(entry: Table, context: Context) -> Problems:
    """env = { NAME = "value" }: plain names, values without spaces or shell characters ($PROJECT allowed)."""
    env, env_table_problems = child_table(entry, "env", context)
    return env_table_problems + flatten(
        context.at("env").at(name).problem("invalid variable name: uppercase letters, digits and '_'")
        if not ENV_NAME.fullmatch(name)
        else pattern_problems(
            value.replace(PROJECT_VARIABLE, "project") if isinstance(value, str) else value,
            ENV_VALUE,
            "value (letters, digits and ._/:,@+=-; $PROJECT allowed)",
            context.at("env").at(name),
        )
        for name, value in env.items()
    )


def context_problems(entry: Table, context: Context) -> Problems:
    """context = [ "line", ... ]: single lines of text for the agent's sandbox notes."""
    lines, list_problems = child_list(entry, "context", context)
    return list_problems + flatten(
        context.at("context").at(i).problem("must be a single line of text")
        if not isinstance(line, str) or any(c in line for c in "\r\n\0")
        else ()
        for i, line in enumerate(lines)
    )


def mounts_problems(entry: Table, context: Context) -> Problems:
    """mounts = [ "node_modules", ... ]: project folders the sandbox replaces with its own."""
    paths, list_problems = child_list(entry, "mounts", context)
    return list_problems + flatten(
        pattern_problems(path, MOUNT_PATH, "folder of the project (plain names, no leading dot)", context.at("mounts").at(i))
        for i, path in enumerate(paths)
    )


def dev_kit_part_problems(entry: Table, allowed: Iterable[str], context: Context) -> Problems:
    """Problems with a register part: its keys, version format, install (checked with a sample version)."""
    description = entry.get("description")
    sample = substituted({VERSION_VARIABLE: DEV_KIT_SAMPLE_VERSION}, dev_kit_install(entry))
    return (
        unknown_keys(entry, allowed, context)
        + (context.at("description").problem("must be a string") if not isinstance(description, str) else ())
        + version_pattern_problems(entry.get("version"), context.at("version"))
        + install_method_problems(sample, context)
        + env_problems(entry, context)
        + context_problems(entry, context)
        + mounts_problems(entry, context)
    )


def parse_dev_kit_part(name: str, entry: Table, allowed: Iterable[str], context: Context) -> tuple[DevKitPart | None, Problems]:
    """A register part, or None and its problems."""
    network_table, network_table_problems = child_table(entry, "network", context)
    network = parse_http_decision(network_table, "allow", context.at("network"))
    problems = dev_kit_part_problems(entry, allowed, context) + network_table_problems + network.problems
    if problems:
        return None, problems
    part = DevKitPart(
        name=name,
        description=entry["description"],
        install=dev_kit_install(entry),
        version=re.compile(entry["version"]),
        network=network.config.network,
        env=tuple(entry.get("env", {}).items()),
        context=tuple(entry.get("context", ())),
        mounts=tuple(entry.get("mounts", ())),
    )
    return part, ()


def parse_dev_kit_component(name: str, entry: Any, context: Context) -> tuple[DevKitPart | None, Problems]:
    """A [<language>.<component>] table."""
    if not TOOL_NAME.fullmatch(name):
        return None, context.problem(f"invalid component name {name!r}: lowercase letters, digits and '-'")
    if not isinstance(entry, Mapping):
        return None, context.problem("must be a table")
    return parse_dev_kit_part(name, entry, DEV_KIT_PART_KEYS, context)


def parse_dev_kit_registry(language: Table, context: Context) -> Parsed:
    """[<language>.registry.network]: the public registry's allow rules."""
    registry, registry_problems = child_table(language, "registry", context)
    network, network_problems_ = child_table(registry, "network", context.at("registry"))
    parsed = parse_http_decision(network, "allow", context.at("registry").at("network"))
    problems = registry_problems + unknown_keys(registry, ("network",), context.at("registry")) + network_problems_
    return Parsed(parsed.config, problems + parsed.problems)


def parse_dev_kit_runtimes(language: Table, context: Context) -> tuple[Mapping[str, DevKitPart], Problems]:
    """[<language>.runtimes.<name>]: the runtimes a config chooses from, each a register part.
    A language with runtimes holds only description, registry and runtimes itself."""
    if "runtimes" not in language:
        return {}, ()
    runtimes, table_problems = child_table(language, "runtimes", context)
    own = unknown_keys(language, DEV_KIT_RUNTIME_LANGUAGE_KEYS, context)
    description = language.get("description")
    description_problems = context.at("description").problem("must be a string") if not isinstance(description, str) else ()
    empty = context.at("runtimes").problem("at least one runtime") if not runtimes and not table_problems else ()
    parsed = tuple(
        (name, parse_dev_kit_component(name, entry, context.at("runtimes").at(name))) for name, entry in runtimes.items()
    )
    problems = table_problems + own + description_problems + empty + flatten(p for _, (_, p) in parsed)
    if problems:
        return {}, problems
    return {name: part for name, (part, _) in parsed if part is not None}, ()


def parse_dev_kit_file(source: str, language: str, document: Table) -> tuple[tuple[DevKit, ...], Problems]:
    """A dev-kits register file: holds [<its file name>], the language, with its components as sub-tables."""
    context = Context(source, "")
    if not TOOL_NAME.fullmatch(language):
        return (), context.problem(f"invalid language {language!r}: lowercase letters, digits and '-'")
    table, table_problems = child_table(document, language, context)
    table_ctx = context.at(language)
    others = flatten(
        context.at(key).problem(f"a dev-kits file holds only its own language {language!r}: move {key!r} to {key}.toml")
        for key in document
        if key != language
    )
    missing = context.problem(f"no [{language}] in its file") if language not in document else ()
    if table_problems or others or missing:
        return (), table_problems + others + missing
    language_entry = {key: value for key, value in table.items() if key in DEV_KIT_LANGUAGE_KEYS}
    runtimes, runtime_problems = parse_dev_kit_runtimes(language_entry, table_ctx)
    interpreter, interpreter_problems = (
        (None, runtime_problems)
        if "runtimes" in language_entry
        else parse_dev_kit_part(language, language_entry, DEV_KIT_PART_KEYS + ("registry",), table_ctx)
    )
    components = tuple(
        parse_dev_kit_component(name, entry, table_ctx.at(name))
        for name, entry in table.items()
        if name not in DEV_KIT_LANGUAGE_KEYS
    )
    registry = parse_dev_kit_registry(table, table_ctx)
    problems = interpreter_problems + flatten(p for _, p in components) + registry.problems
    if problems:
        return (), problems
    kit = DevKit(
        language=language,
        interpreter=interpreter,
        components={part.name: part for part, _ in components if part is not None},
        registry=registry.config.network,
        runtimes=runtimes,
    )
    return (kit,), ()


def parse_agent_file(source: str, name: str, document: Table) -> tuple[tuple[Agent, ...], Problems]:
    """An agents register file: holds [<its file name>] with description and [<name>.network] (allow rules)."""
    context = Context(source, "")
    if not TOOL_NAME.fullmatch(name):
        return (), context.problem(f"invalid agent {name!r}: lowercase letters, digits and '-'")
    others = flatten(
        context.at(key).problem(f"an agents file holds only its own agent {name!r}") for key in document if key != name
    )
    table, table_problems = child_table(document, name, context)
    entry_ctx = context.at(name)
    description = table.get("description")
    version, min_version = table.get("version", ""), table.get("min-version", "")
    sbx_agent, secret = table.get("sbx-agent", name), table.get("secret", "")
    network_table, network_table_problems = child_table(table, "network", entry_ctx)
    network = parse_http_decision(network_table, "allow", entry_ctx.at("network"))
    problems = (
        others
        + (context.problem(f"no [{name}] in its file") if name not in document else ())
        + table_problems
        + unknown_keys(table, AGENT_KEYS, entry_ctx)
        + (entry_ctx.at("description").problem("must be a string") if not isinstance(description, str) else ())
        + network_table_problems
        + network.problems
        + register_version_problems(version, min_version, entry_ctx)
        + (entry_ctx.at("sbx-agent").problem("must be an sbx agent name or an image reference")
           if not (isinstance(sbx_agent, str) and SBX_AGENT.fullmatch(sbx_agent)) else ())
        + (entry_ctx.at("secret").problem("must be an sbx secret name: lowercase letters, digits and '-'")
           if not (isinstance(secret, str) and (secret == "" or TOOL_NAME.fullmatch(secret))) else ())
    )
    if problems:
        return (), problems
    return (Agent(name, description, network.config.network, version, min_version, sbx_agent, secret),), ()


def version_key(version: str) -> tuple[int, ...]:
    """A version (digits and dots) as numbers, to compare: 3.10 > 3.9."""
    return tuple(int(part) for part in version.split("."))


def register_version_problems(version: object, min_version: object, context: Context) -> Problems:
    """An agent's version and min-version: both or neither, versions, version >= min-version."""
    if version == "" and min_version == "":
        return ()
    bad = tuple(
        context.at(key).problem("must be a version: digits and dots")
        for key, value in (("version", version), ("min-version", min_version))
        if not (isinstance(value, str) and AGENT_VERSION.fullmatch(value))
    )
    if bad:
        return bad
    assert isinstance(version, str) and isinstance(min_version, str)
    if version_key(version) < version_key(min_version):
        return context.at("version").problem(f"{version} is older than min-version {min_version}")
    return ()


def with_agents(agents: tuple[Agent, ...], selected: str | None, parsed: Parsed) -> Parsed:
    """The enabled agents (default: claude), each known to the register; the rules of the
    selected one (default: the first enabled) are added: one sandbox per agent."""
    known = {agent.name: agent for agent in agents}
    enabled = parsed.config.agents or DEFAULT_AGENTS
    agent = selected or enabled[0]
    context = Context("merged config", "project.agents.enabled")
    supported = ", ".join(sorted(known))
    unknown = flatten(
        context.problem(f"unknown agent {name!r} (supported: {supported})") for name in enabled if name not in known
    )
    not_enabled = () if agent in enabled else context.problem(f"agent {agent!r} is not enabled (enabled: {', '.join(enabled)})")
    network = known[agent].network if agent in known and agent in enabled else NetworkPolicy()
    return Parsed(
        replace(parsed.config, agents=enabled, network=merge_network(parsed.config.network, network)),
        parsed.problems + unknown + not_enabled + agent_version_problems(known, parsed.config.agent_versions),
    )


def agent_version_problems(known: Mapping[str, Agent], versions: tuple[tuple[str, str], ...]) -> Problems:
    """[project.agents.<agent>] version: a known agent that Chol installs, at its min-version or later."""
    def problems(name: str, version: str) -> Problems:
        context = Context("merged config", f"project.agents.{name}.version")
        if name not in known:
            return context.problem(f"unknown agent {name!r} (supported: {', '.join(sorted(known))})")
        agent = known[name]
        if not agent.version:
            return context.problem(f"agent {name!r} has no version setting: its sbx kit installs it")
        if version_key(version) < version_key(agent.min_version):
            return context.problem(f"{version} is older than {agent.min_version}, the oldest version Chol accepts")
        return ()

    return flatten(problems(name, version) for name, version in versions)


def agent_version(agents: tuple[Agent, ...], versions: tuple[tuple[str, str], ...], name: str) -> str:
    """The version Chol installs of an agent: the config's, else the register's tested one ("" = its kit's)."""
    configured = dict(versions)
    register = next((agent.version for agent in agents if agent.name == name), "")
    return configured.get(name, register) if register else ""


def chosen_part(kit: DevKit, choice: DevKitChoice) -> DevKitPart | None:
    """The register part a [smart.dev-kits] value names (None: unknown component)."""
    if choice.component:
        return kit.components.get(choice.component)
    return kit.runtimes.get(choice.runtime) if kit.runtimes else kit.interpreter


def dev_kit_choice_conflicts(kits: Mapping[str, DevKit], choice: DevKitChoice) -> Problems:
    """An unknown language or component, or a version the register does not accept."""
    context = Context("merged config", f"smart.dev-kits.{choice.language}.{choice.component or DEV_KIT_CONFIG_VERSION}")
    kit = kits.get(choice.language)
    if kit is None:
        return context.problem(f"unknown language {choice.language!r} (see lib/smart_registers/dev_kits/)")
    runtimes = ", ".join(sorted(kit.runtimes))
    runtime_context = Context("merged config", f"smart.dev-kits.{choice.language}.{DEV_KIT_CONFIG_RUNTIME}")
    if not choice.component and kit.runtimes and not choice.runtime:
        return runtime_context.problem(f"required: the {choice.language} runtime (known: {runtimes})")
    if not choice.component and kit.runtimes and choice.runtime not in kit.runtimes:
        return runtime_context.problem(f"unknown runtime {choice.runtime!r} (known: {runtimes})")
    if not choice.component and choice.runtime and not kit.runtimes:
        return runtime_context.problem(f"{choice.language} has no runtimes to choose from")
    part = chosen_part(kit, choice)
    if part is None:
        known = ", ".join(sorted(kit.components)) or "none"
        return context.problem(f"unknown component {choice.component!r} of {choice.language} (known: {known})")
    if not part.version.fullmatch(choice.version):
        return context.problem(f"version {choice.version!r} does not match the accepted format {part.version.pattern!r}")
    return ()


def dev_kit_network(kits: Mapping[str, DevKit], choices: Iterable[DevKitChoice]) -> NetworkPolicy:
    """The rules of the chosen parts, and each language's registry when one of its components is chosen."""
    valid = tuple(choices)
    parts = tuple(part for choice in valid if (part := chosen_part(kits[choice.language], choice)) is not None)
    registries = tuple(kits[language].registry for language in unique(c.language for c in valid if c.component))
    return reduce(merge_network, chain((part.network for part in parts), registries), NetworkPolicy())


def with_dev_kits(kits: tuple[DevKit, ...], parsed: Parsed) -> Parsed:
    """Reject unknown languages, components and versions; add the network rules of the chosen ones."""
    known = {kit.language: kit for kit in kits}
    conflicts = tuple((choice, dev_kit_choice_conflicts(known, choice)) for choice in parsed.config.dev_kits)
    valid = tuple(choice for choice, problems in conflicts if not problems)
    network = merge_network(parsed.config.network, dev_kit_network(known, valid))
    return Parsed(replace(parsed.config, network=network), parsed.problems + flatten(p for _, p in conflicts))


def dev_kit_tool_name(choice: DevKitChoice) -> str:
    """The tool name of a chosen part: the language, or language-component."""
    return f"{choice.language}-{choice.component}" if choice.component else choice.language


def dev_kit_tools(kits: tuple[DevKit, ...], choices: Iterable[DevKitChoice]) -> tuple[Tool, ...]:
    """The image tools of the chosen parts, $VERSION replaced (choices already checked by with_dev_kits)."""
    known = {kit.language: kit for kit in kits}
    return tuple(
        tool_of(
            dev_kit_tool_name(choice),
            substituted({VERSION_VARIABLE: choice.version}, part.install),
            NetworkPolicy(),
        )
        for choice in choices
        if (part := chosen_part(known[choice.language], choice)) is not None
    )


def chosen_parts(kits: tuple[DevKit, ...], choices: Iterable[DevKitChoice]) -> tuple[tuple[DevKitChoice, DevKitPart], ...]:
    """Each chosen part with its choice (choices already checked by with_dev_kits)."""
    known = {kit.language: kit for kit in kits}
    return tuple(
        (choice, part) for choice in choices if (part := chosen_part(known[choice.language], choice)) is not None
    )


def dev_kit_env(project: str, parts: Iterable[tuple[DevKitChoice, DevKitPart]]) -> tuple[str, ...]:
    """The "NAME=value" sandbox variables of the chosen parts ($PROJECT replaced), first one per name kept."""
    pairs = tuple((name, value.replace(PROJECT_VARIABLE, project)) for _, part in parts for name, value in part.env)
    names = unique(name for name, _ in pairs)
    return tuple(f"{name}={dict(reversed(pairs))[name]}" for name in names)


def dev_kit_context(project: str, parts: Iterable[tuple[DevKitChoice, DevKitPart]]) -> tuple[str, ...]:
    """The agent's notes of the chosen parts, $VERSION and $PROJECT replaced, as Markdown list items."""
    return tuple(
        f"- {substituted({VERSION_VARIABLE: choice.version, PROJECT_VARIABLE: project}, line)}"
        for choice, part in parts
        for line in part.context
    )


def dev_kit_mounts(parts: Iterable[tuple[DevKitChoice, DevKitPart]]) -> tuple[str, ...]:
    """The project folders the chosen parts replace with sandbox-only folders, each once."""
    return tuple(unique(path for _, part in parts for path in part.mounts))


def dev_kit_requirement_problems(kits: tuple[DevKit, ...], tools: Iterable[Tool], choices: Iterable[DevKitChoice]) -> Problems:
    """A tool requiring "dev-kits.<language>.<component>": the register must have it, the config must enable it."""
    known = {kit.language: kit for kit in kits}
    chosen = frozenset((choice.language, choice.component) for choice in choices)
    requirements = (
        (tool, match)
        for tool in tools
        for required in tool.requires
        if (match := DEV_KIT_REQUIREMENT.fullmatch(required))
    )
    return flatten(
        Context("lib/tools.toml", f"tools.{tool.name}.requires").problem(f"unknown dev-kit component {match.group(0)!r}")
        if match["component"] not in getattr(known.get(match["language"]), "components", {})
        else Context("merged config", f"project.tools.install {tool.name!r}").problem(
            f"needs [smart.dev-kits.{match['language']}] {match['component']} = \"<version>\" (and version)"
        )
        if (match["language"], match["component"]) not in chosen
        else ()
        for tool, match in requirements
    )


def skill_requirement_problems(skills: Iterable[Skill], choices: Iterable[DevKitChoice]) -> Problems:
    """A skill requiring "dev-kits.<language>.<component>": the config must enable it."""
    chosen = frozenset(f"dev-kits.{choice.language}.{choice.component}" for choice in choices)
    return flatten(
        Context("merged config", f"smart.agents.skills {skill.repo} {skill.name!r}").problem(
            f"needs [smart.dev-kits.{match['language']}] {match['component']} = \"<version>\" (and version)"
        )
        for skill in skills
        for required in skill.requires
        if required not in chosen and (match := DEV_KIT_REQUIREMENT.fullmatch(required))
    )


def dev_kit_tool_collisions(catalog: Catalog, tools: Iterable[Tool]) -> Problems:
    """A dev-kit tool must not take the name of a catalog tool (their kit stages would clash)."""
    return flatten(
        Context("merged config", "smart.dev-kits").problem(f"{tool.name!r} is also a tool of lib/tools.toml")
        for tool in tools
        if tool.name in catalog
    )


# --- Merged config checks (pure) ----------------------------------------------


def denies_host(pattern: str, host: str) -> bool:
    """Whether a deny host pattern covers host (ports ignored, on purpose)."""
    denied, target = host_name(pattern), host_name(host)
    prefix = next((p for p in WILDCARD_PREFIXES if denied.startswith(p)), "")
    if not prefix:
        return denied == target
    domain = denied[len(prefix) :]
    return target == domain or target.endswith(f".{domain}")


def allowed_hosts_with_origin(policy: NetworkPolicy) -> tuple[tuple[str, str], ...]:
    """Every host the policy allows, with the rule that allows it."""
    return tuple(
        chain(
            ((host, "hosts.allow") for host in policy.allow_hosts),
            ((rule.host, f"http.rules.allow {rule.method}") for rule in policy.http_rules if rule.decision == "allow"),
        )
    )


def denied_host_conflicts(policy: NetworkPolicy) -> Problems:
    """A denied host must not be allowed, neither as a host nor by an HTTP allow rule."""
    return tuple(
        Problem("merged config", origin, f"{host!r} is allowed but denied by hosts.deny {pattern!r}")
        for (host, origin), pattern in product(allowed_hosts_with_origin(policy), policy.deny_hosts)
        if denies_host(pattern, host)
    )


def is_within(inner: str, outer: str) -> bool:
    """Whether network inner lies inside (or equals) network outer."""
    first, second = parse_network(inner), parse_network(outer)
    if isinstance(first, ipaddress.IPv4Network) and isinstance(second, ipaddress.IPv4Network):
        return first.subnet_of(second)
    if isinstance(first, ipaddress.IPv6Network) and isinstance(second, ipaddress.IPv6Network):
        return first.subnet_of(second)
    return False


def denied_network_conflicts(policy: NetworkPolicy) -> Problems:
    """An allowed IP or range must not lie inside a denied range (deny would win anyway)."""
    return tuple(
        Problem("merged config", "ip.allow", f"{allowed!r} is allowed but inside denied {denied!r}")
        for allowed, denied in product(policy.allow_networks, policy.deny_networks)
        if is_within(allowed, denied)
    )


def http_rule_key(rule: HttpRule) -> tuple[str, str, str | None]:
    """What identifies an HTTP rule regardless of its decision."""
    return rule.host, rule.method, rule.path


def http_rule_conflicts(policy: NetworkPolicy) -> Problems:
    """The same HTTP rule must not be both allowed and denied."""
    denied = frozenset(http_rule_key(rule) for rule in policy.http_rules if rule.decision == "deny")
    return tuple(
        Problem(
            "merged config",
            f"http.rules {rule.method} {rule.host} {rule.path or '(all paths)'}",
            "both allowed and denied",
        )
        for rule in policy.http_rules
        if rule.decision == "allow" and http_rule_key(rule) in denied
    )


def permission_conflicts(claude: ClaudePermissions) -> Problems:
    """A Claude permission rule must be in only one of allow / ask / deny."""
    lists = {"allow": claude.allow, "ask": claude.ask, "deny": claude.deny}
    return tuple(
        Problem("merged config", "claude permissions", f"{rule!r} is in both {first} and {second}")
        for first, second in (("allow", "ask"), ("allow", "deny"), ("ask", "deny"))
        for rule in lists[first]
        if rule in lists[second]
    )


def missing_project_settings(project: ProjectSettings) -> Problems:
    """Settings the merged config must provide (more with provider "github")."""
    if project.vcs_provider is None:
        return Context("merged config", "project.vcs.provider").problem('required: "github" or "none"')
    if project.vcs_provider == "none":
        return ()
    required = (
        (project.repository, "project.vcs.url"),
        (project.git_name, "project.agents.claude.git.name"),
        (project.git_email, "project.agents.claude.git.email"),
    )
    return flatten(Context("merged config", key).problem("required") for value, key in required if value is None)


def checked(parsed: Parsed) -> Parsed:
    """Add the merged-config conflicts and missing settings to the problems."""
    network, claude = parsed.config.network, parsed.config.claude
    conflicts = (
        denied_host_conflicts(network)
        + denied_network_conflicts(network)
        + http_rule_conflicts(network)
        + permission_conflicts(claude)
        + missing_project_settings(parsed.config.project)
    )
    return Parsed(parsed.config, parsed.problems + conflicts)


# --- Claude settings policy (pure) -------------------------------------------

CLAUDE_POLICY_LEVELS = ("required", "recommended", "forbidden")
FORBIDDEN_SECTIONS = ("keys", "values")


@dataclass(frozen=True)
class ClaudePolicy:
    """Chol's Claude settings (share/claude-settings.toml), by level."""

    required: Table
    recommended: Table
    forbidden: Table


def child_location(location: str, key: str) -> str:
    """The dotted location of key below location."""
    return f"{location}.{key}" if location else key


def merged_value(first: Any, second: Any, location: str) -> tuple[Any, tuple[str, ...]]:
    """Tables merged by key, lists joined without duplicates, equal scalars kept; else a problem."""
    if isinstance(first, Mapping) and isinstance(second, Mapping):
        return merged_tables(first, second, location)
    if isinstance(first, list) and isinstance(second, list):
        return list(unique(chain(first, second))), ()
    return first, (() if first == second else (f"{location}: required and recommended values differ",))


def merged_entry(first: Table, second: Table, key: str, location: str) -> tuple[Any, tuple[str, ...]]:
    """The merged value of key, present in first, second or both."""
    if key not in second:
        return first[key], ()
    if key not in first:
        return second[key], ()
    return merged_value(first[key], second[key], child_location(location, key))


def merged_tables(first: Table, second: Table, location: str = "") -> tuple[dict[str, Any], tuple[str, ...]]:
    """Deep merge of two settings tables, first's key order kept, and the problems."""
    entries = tuple((key, merged_entry(first, second, key, location)) for key in unique(chain(first, second)))
    return {key: value for key, (value, _) in entries}, flatten(problems for _, (_, problems) in entries)


def policy_settings(policy: ClaudePolicy) -> Table:
    """Recommended and required settings in one table (problems were reported when reading)."""
    return merged_tables(policy.recommended, policy.required)[0]


def permission_shape_problems(level: str, table: Table) -> tuple[str, ...]:
    """The permission lists of a level must be lists of strings."""
    permissions = table.get("permissions", {})
    if not isinstance(permissions, Mapping):
        return (f"{level}.permissions: must be a table",)
    return tuple(
        f"{level}.permissions.{name}: must be a list of strings"
        for name in PERMISSION_LISTS
        if name in permissions and not is_string_list(permissions[name])
    )


def forbidden_value_problems(table: Table, location: str) -> tuple[str, ...]:
    """Every leaf of [forbidden.values] is a list of forbidden values."""
    return flatten(
        forbidden_value_problems(value, child_location(location, key))
        if isinstance(value, Mapping)
        else non_empty_list_problems(value, child_location(location, key))
        for key, value in table.items()
    )


def non_empty_list_problems(value: Any, location: str) -> tuple[str, ...]:
    """A forbidden value list: a non-empty list."""
    return () if isinstance(value, list) and value else (f"{location}: must be a non-empty list",)


def is_string_list(value: Any) -> bool:
    """A list whose items are all strings."""
    return isinstance(value, list) and len(strings_of(value)) == len(value)


def forbidden_problems(forbidden: Table) -> tuple[str, ...]:
    """[forbidden]: keys (dotted names, forbidden whatever their value) and values."""
    keys, values = forbidden.get("keys", []), forbidden.get("values", {})
    return (
        tuple(f"forbidden.{key}: unknown key" for key in forbidden if key not in FORBIDDEN_SECTIONS)
        + (() if is_string_list(keys) else ("forbidden.keys: must be a list of strings",))
        + (
            forbidden_value_problems(values, "forbidden.values")
            if isinstance(values, Mapping)
            else ("forbidden.values: must be a table",)
        )
    )


def claude_policy_problems(document: Table) -> tuple[str, ...]:
    """Structure problems of share/claude-settings.toml (Chol's own file)."""
    unknown = tuple(f"{key}: unknown level" for key in document if key not in CLAUDE_POLICY_LEVELS)
    not_tables = tuple(
        f"{level}: must be a table"
        for level in CLAUDE_POLICY_LEVELS
        if not isinstance(document.get(level, {}), Mapping)
    )
    if unknown or not_tables:
        return unknown + not_tables
    required, recommended = document.get("required", {}), document.get("recommended", {})
    forbidden = document.get("forbidden", {})
    structure = (
        permission_shape_problems("required", required)
        + permission_shape_problems("recommended", recommended)
        + forbidden_problems(forbidden)
    )
    if structure:
        return structure
    both = merge_claude(claude_permissions_of(required), claude_permissions_of(recommended))
    return (
        merged_tables(recommended, required)[1]
        + tuple(f"permissions: {problem.message}" for problem in permission_conflicts(both))
        + forbidden_overlaps("required", required, forbidden)
        + forbidden_overlaps("recommended", recommended, forbidden)
    )


MISSING = object()


def value_at(table: Table, dotted: str) -> Any:
    """The value at a dotted key path (env.ANTHROPIC_BASE_URL), or MISSING."""
    return reduce(
        lambda node, key: node.get(key, MISSING) if isinstance(node, Mapping) else MISSING, dotted.split("."), table
    )


def forbidden_value_paths(table: Table, location: str = "") -> tuple[tuple[str, list[Any]], ...]:
    """The (dotted key, forbidden values) leaves of [forbidden.values]."""
    return flatten(
        forbidden_value_paths(value, child_location(location, key))
        if isinstance(value, Mapping)
        else ((child_location(location, key), value),)
        for key, value in table.items()
    )


def same_value(first: Any, second: Any) -> bool:
    """Equal and of the same type (true is not 1)."""
    return type(first) is type(second) and first == second


def forbidden_hits(value: Any, forbidden_values: Sequence[Any]) -> tuple[Any, ...]:
    """The forbidden values a setting holds: itself, or its list items."""
    if value is MISSING:
        return ()
    items = value if isinstance(value, (list, tuple)) else (value,)
    return tuple(item for item in items if any(same_value(item, banned) for banned in forbidden_values))


def forbidden_overlaps(level: str, settings: Table, forbidden: Table) -> tuple[str, ...]:
    """Entries of a level of Chol's own file that its [forbidden] section bans."""
    keys = tuple(
        f"{level}.{key}: forbidden key" for key in forbidden.get("keys", []) if value_at(settings, key) is not MISSING
    )
    values = tuple(
        f"{level}.{path}: {json.dumps(hit)} is forbidden"
        for path, banned in forbidden_value_paths(forbidden.get("values", {}))
        for hit in forbidden_hits(value_at(settings, path), banned)
    )
    return keys + values


def forbidden_permission_problems(claude: ClaudePermissions, forbidden: Table) -> Problems:
    """Merged permission rules (config included) that share/claude-settings.toml forbids."""
    lists = {"allow": claude.allow, "ask": claude.ask, "deny": claude.deny}
    return tuple(
        Problem("merged config", f"claude permissions.{name}", f"{rule!r} is forbidden (share/claude-settings.toml)")
        for name in PERMISSION_LISTS
        for rule in forbidden_hits(lists[name], forbidden_list(forbidden, name))
    )


def forbidden_list(forbidden: Table, name: str) -> Sequence[Any]:
    """The forbidden rules of one permission list ([forbidden.values] permissions.<name>)."""
    values = value_at(forbidden.get("values", {}), f"permissions.{name}")
    return values if isinstance(values, list) else ()


def kept_recommended(required: ClaudePermissions, recommended: ClaudePermissions) -> ClaudePermissions:
    """Recommended rules not already in a required list: a required or config rule in another list wins."""
    taken = set(chain(required.allow, required.ask, required.deny))
    return ClaudePermissions(
        *(tuple(rule for rule in getattr(recommended, name) if rule not in taken) for name in PERMISSION_LISTS)
    )


# --- Output values (pure) -----------------------------------------------------


def http_rule_entry(rule: HttpRule) -> str:
    """The "decision|host|METHOD|path" form (empty path = all paths)."""
    return f"{rule.decision}|{rule.host}|{rule.method}|{rule.path or ''}"


def render_claude_settings(settings: Table, claude: ClaudePermissions) -> str:
    """The settings JSON with the merged permission lists, everything else unchanged."""
    current = settings.get("permissions", {})
    permissions = current if isinstance(current, Mapping) else {}
    others = {key: value for key, value in permissions.items() if key not in PERMISSION_LISTS}
    merged = {"allow": list(claude.allow), "ask": list(claude.ask), "deny": list(claude.deny), **others}
    return json.dumps({**settings, "permissions": merged}, indent=2) + "\n"


def stage_name(tool: Tool) -> str:
    """Build stage of a tool image in the kit's Dockerfile."""
    return f"tool-{tool.name}"


LINKS_ROOT = "/chol-links"


def links_stage(tool: Tool) -> tuple[str, ...]:
    """A stage on the tool's image making its symlinks under LINKS_ROOT (needs sh, mkdir, ln there).

    Paths are checked absolute paths without . or .. segments ([A-Za-z0-9._-] only), and
    still passed after `--`, so none can be read as an option."""
    if not tool.links:
        return ()
    commands = " && ".join(
        f"mkdir -p -- {LINKS_ROOT}{PurePosixPath(step.link).parent} && ln -s -- {step.target} {LINKS_ROOT}{step.link}"
        for step in tool.links
    )
    return (f"  FROM {stage_name(tool)} AS {stage_name(tool)}-links", f"  RUN {commands}")


# --- Managed agent settings (Vibe): share/<agent>-settings.toml -> a root-owned file -----

MANAGED_CONFIG_DIR = "/etc/mistral-vibe"
MANAGED_CONFIG_FILE = f"{MANAGED_CONFIG_DIR}/managed_config.toml"
MANAGED_CONFIG_NOTE = "Written by Chol: managed_config.toml holds the settings the agent can't change."
# The tools whose denylist gets the config Chol runs under
MANAGED_WRITE_TOOLS = ("write_file", "edit")


def toml_value(value: Any) -> str:
    """A TOML value: a string (JSON escapes are valid TOML), a boolean, an integer or a list of them."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value)
    items = "".join(f"  {toml_value(item)},\n" for item in value)
    return f"[\n{items}]" if items else "[]"


def render_toml(table: Table, prefix: tuple[str, ...] = ()) -> tuple[str, ...]:
    """A table as TOML lines: its values, then each sub-table under its dotted header."""
    values = tuple(f"{key} = {toml_value(value)}" for key, value in table.items() if not isinstance(value, Mapping))
    header = (f"[{'.'.join(prefix)}]",) if prefix and values else ()
    subs = (render_toml(value, (*prefix, key)) for key, value in table.items() if isinstance(value, Mapping))
    tables = chain.from_iterable(sub if sub[:1] == ("",) else ("", *sub) for sub in subs if sub)
    return (*header, *values, *tables)


def managed_settings_problems(settings: Table, context: Context) -> Problems:
    """The value types render_toml writes (keys: letters, digits, _ and -), and the denylists Chol adds to."""
    def problems(table: Table, ctx: Context) -> Problems:
        def value_problems(key: str, value: Any) -> Problems:
            if not TOML_BARE_KEY.fullmatch(key):
                return ctx.at(key).problem("key must be letters, digits, '_' or '-'")
            if isinstance(value, Mapping):
                return problems(value, ctx.at(key))
            items = value if isinstance(value, list) else (value,)
            if all(isinstance(item, (str, bool, int)) for item in items):
                return ()
            return ctx.at(key).problem("must be a string, a boolean, an integer or a list of them")

        return flatten(value_problems(key, value) for key, value in table.items())

    tools = settings.get("tools", {})
    missing = flatten(
        context.at(f"tools.{tool}.denylist").problem("required: a list (Chol adds the config's path to it)")
        for tool in MANAGED_WRITE_TOOLS
        if not isinstance(tools, Mapping)
        or not isinstance(tools.get(tool), Mapping)
        or not isinstance(tools[tool].get("denylist"), list)
    )
    return problems(settings, context) + missing


def managed_config(settings: Table, config_project_path: str | None) -> str:
    """The managed config: the settings, with the config Chol runs under denied to the write tools."""
    header = "# Written by Chol from share/vibe-settings.toml: the settings the agent can't change\n"
    if not config_project_path:
        return header + "\n".join(render_toml(settings)) + "\n"
    pattern = f"**/{config_project_path}"
    tools = settings["tools"]
    denied = {
        tool: {**tools[tool], "denylist": list(unique((*tools[tool]["denylist"], pattern)))}
        for tool in MANAGED_WRITE_TOOLS
    }
    return header + "\n".join(render_toml({**settings, "tools": {**tools, **denied}})) + "\n"


def heredoc_copy(path: str, mode: str, text: str) -> tuple[str, ...]:
    """A Dockerfile COPY of text to path, from a quoted heredoc (nothing expanded) whose end
    word is no line of text."""
    lines = text.rstrip("\n").split("\n")
    end = next(word for word in (f"CHOL_EOF{'_' * n}" for n in range(len(lines) + 1)) if word not in lines)
    return (f"  COPY --chmod={mode} <<'{end}' {path}", *(f"  {line}" if line else "" for line in lines), f"  {end}")


# --- Vibe: installed by Chol (the sbx image's copy ignores the managed config) ------

VIBE_HOME = "/home/agent/.vibe"
VIBE_ROOT = "/opt/chol-vibe"
VIBE_BIN = f"{VIBE_ROOT}/bin/vibe"
# Vibe's notes: agent-context@1 does not reach Vibe, which reads ~/.vibe/AGENTS.md
VIBE_NOTES = f"{MANAGED_CONFIG_DIR}/AGENTS.chol.md"
# Open only while the install hooks run (uv: the package index, and a Python if it needs one)
VIBE_INSTALL_HOSTS = (
    "pypi.org",
    "files.pythonhosted.org",
    "github.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
)
# Run as root by the install hook, the version (digits and dots) as $1: uv installs Vibe,
# its Python included, in VIBE_ROOT, root-owned (the agent can't change it).
VIBE_INSTALL_SCRIPT = f"""set -e
export PATH="$PATH:/usr/local/bin:/home/agent/.local/bin"
export UV_TOOL_DIR={VIBE_ROOT}/tools UV_TOOL_BIN_DIR={VIBE_ROOT}/bin
export UV_PYTHON_INSTALL_DIR={VIBE_ROOT}/python UV_CACHE_DIR=/tmp/chol-vibe-uv-cache
uv tool install "mistral-vibe==$1"
rm -rf /tmp/chol-vibe-uv-cache
{VIBE_BIN} --version
"""
# Run as root at install and startup: `vibe` on PATH is Chol's (plain `sbx run` too), and
# Vibe's notes are in place (the agent owns ~/.vibe: it can remove them; a restart puts
# them back). A symlink planted at AGENTS.md is removed, not followed.
# Defaults the user can change: the project's .vibe/config.toml wins over this file.
# Vibe's own default is accept-edits, but a GrowthBook experiment (below this layer) can
# move it; written only when the file is missing, never replaced.
VIBE_USER_CONFIG = f"{VIBE_HOME}/config.toml"
VIBE_USER_DEFAULTS = (
    "# Written by Chol when missing, never replaced: yours to change.",
    "# A project .vibe/config.toml wins over it. Chol locks: /etc/mistral-vibe/managed_config.toml",
    'default_approval_policy = "accept-edits"',
)

# ~/.vibe is the agent's: no file there is followed as root (noclobber = O_EXCL, which
# refuses a planted symlink, even a dangling one).
VIBE_SETUP_SCRIPT = f"""set -e
if [ -d /home/agent/.local/bin ]; then ln -sfn {VIBE_BIN} /home/agent/.local/bin/vibe; fi
if [ ! -d {VIBE_HOME} ]; then install -d -m 0700 -o agent -g "$(id -gn agent)" {VIBE_HOME}; fi
rm -f {VIBE_HOME}/AGENTS.md
cp {VIBE_NOTES} {VIBE_HOME}/AGENTS.md
chmod 0644 {VIBE_HOME}/AGENTS.md
if [ ! -e {VIBE_USER_CONFIG} ] && [ ! -L {VIBE_USER_CONFIG} ]; then
  (set -C; printf '%s\\n' {" ".join(shlex.quote(line) for line in VIBE_USER_DEFAULTS)} > {VIBE_USER_CONFIG})
  chown agent:"$(id -gn agent)" {VIBE_USER_CONFIG}
  chmod 0644 {VIBE_USER_CONFIG}
fi
"""


def agent_kit_files(agent: str, settings: str, notes: str) -> tuple[tuple[str, str, str], ...]:
    """The files a Vibe kit writes, (path, mode, text): a note first, so that COPY makes
    the folder 0755 (--chmod applies to the folders it creates), then the 0644 managed
    config and notes. None for another agent."""
    if agent != "vibe":
        return ()
    return (
        (f"{MANAGED_CONFIG_DIR}/README.chol", "0755", MANAGED_CONFIG_NOTE),
        (MANAGED_CONFIG_FILE, "0644", settings),
        (VIBE_NOTES, "0644", notes),
    )


def yaml_script(script: str) -> tuple[str, ...]:
    """A script as the `|` block of a hook command (indented under `- |`)."""
    return ("            - |", *(f"              {line}" if line else "" for line in script.rstrip("\n").split("\n")))


def shell_hook(script: str, arguments: Sequence[str], description: str) -> tuple[str, ...]:
    """A root hook running script with /bin/sh, arguments as $1... (quoted YAML strings)."""
    return (
        "        - command:",
        "            - /bin/sh",
        "            - -c",
        *yaml_script(script),
        "            - sh",
        *(f"            - {json.dumps(argument)}" for argument in arguments),
        '          user: "0"',
        f"          description: {json.dumps(description)}",
    )


def vibe_hooks(agent: str, version: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The install and startup hooks of a Vibe sandbox, (install, startup); none for another agent."""
    if agent != "vibe":
        return (), ()
    setup = shell_hook(VIBE_SETUP_SCRIPT, (), "Chol: vibe on PATH is Chol's, Vibe's notes in ~/.vibe")
    install = shell_hook(VIBE_INSTALL_SCRIPT, (version,), f"Chol: Vibe {version} with uv, in {VIBE_ROOT}")
    return (*install, *setup), setup


def vibe_network_block(agent: str) -> tuple[str, ...]:
    """A Vibe kit's network-policy capability: the install hosts, during install only."""
    if agent != "vibe":
        return ()
    return (
        "  - type: com.docker.sandbox/network-policy@1",
        "    config:",
        "      install:",
        "        allow:",
        *(f"          - {host}" for host in VIBE_INSTALL_HOSTS),
    )


def kit_build_block(images: Iterable[tuple[Tool, str]], files: Sequence[tuple[str, str, str]] = ()) -> str:
    """The kit's `build:` block copying image tools and writing files ((path, mode, text)), or "" if none."""
    pinned = tuple(images)
    if not pinned and not files:
        return ""
    stages = (f"  FROM {tool.image}@{digest} AS {stage_name(tool)}" for tool, digest in pinned)
    link_stages = chain.from_iterable(links_stage(tool) for tool, _ in pinned)
    copies = (
        f"  COPY --from={stage_name(tool)} {step.source} {step.target}" for tool, _ in pinned for step in tool.copies
    )
    link_copies = (f"  COPY --from={stage_name(tool)}-links {LINKS_ROOT}/ /" for tool, _ in pinned if tool.links)
    written = chain.from_iterable(heredoc_copy(*file) for file in files)
    return "\n".join(
        (
            "build: |",
            "  # syntax=docker/dockerfile:1",
            *stages,
            *link_stages,
            "  FROM scratch",
            *copies,
            *link_copies,
            *written,
        )
    )


def mount_hook(mounts: Sequence[str], script: str) -> tuple[str, ...]:
    """The hook mounting sandbox-only folders over project folders, or () if none.

    The same hook runs at install (before the agent attaches) and at startup (after a restart,
    when the mounts are gone); it leaves a mounted folder alone. Paths are MOUNT_PATH-checked.
    """
    if not mounts:
        return ()
    body = "\n".join(f"              {line}" if line else "" for line in script.rstrip("\n").split("\n"))
    return (
        "        - command:",
        "            - /usr/bin/python3",
        "            - -I",
        "            - -c",
        "            - |",
        body,
        f"            - {MOUNTS_ROOT}",
        *(f"            - {path}" for path in mounts),
        '          user: "0"',
        "          env: [WORKSPACE_DIR]",
        '          description: "Chol: sandbox-only folders over the project\'s (' + ", ".join(mounts) + ')"',
    )


def kit_lifecycle_block(
    install: Sequence[str], startup: Sequence[str], capabilities: Sequence[str] = ()
) -> str:
    """The kit's lifecycle capability with its install and startup hooks (YAML lines), after
    other capabilities' lines, or "" if there is nothing."""
    hooks = (
        ("  - type: com.docker.sandbox/lifecycle@1", "    config:")
        + (("      install:", *install) if install else ())
        + (("      startup:", *startup) if startup else ())
        if install or startup
        else ()
    )
    return "\n".join((*capabilities, *hooks))


def replace_marker(text: str, marker: str, block: str) -> str:
    """text with the marker line replaced by block (removed if block is empty)."""
    lines = text.split("\n")
    return "\n".join(chain.from_iterable(((block,) if block else ()) if line == marker else (line,) for line in lines))


def single_marker_problems(text: str, marker: str, where: str) -> Problems:
    """A problem unless marker appears exactly once as a line of text."""
    if text.split("\n").count(marker) == 1:
        return ()
    return Context(where, marker).problem("marker must appear exactly once")


# --- Input / output (impure edges) --------------------------------------------


class ConfigError(Exception):
    """A config or target file cannot be read or parsed."""


def read_toml(path: Path) -> Table:
    """Parse a TOML file, raising ConfigError if it is missing or invalid."""
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except FileNotFoundError as error:
        raise ConfigError(f"{path} not found") from error
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ConfigError(f"cannot read {path}: {error}") from error


def read_register(folder: Path) -> tuple[Register, Problems]:
    """The sites of every register file in a folder (*.toml, the file name is its topic)."""
    files = sorted(folder.glob("*.toml"))
    if not files:
        raise ConfigError(f"no register file in {folder}")
    return combine_registers(parse_topic_file(str(path), path.stem, read_toml(path)) for path in files)


def read_bundles(folder: Path, sites: Register) -> tuple[tuple[Bundle, ...], Problems]:
    """The bundles of every bundle file in a folder (*.toml, the file name is the bundle); none if no folder."""
    parts = tuple(parse_bundle_file(str(path), path.stem, read_toml(path), sites) for path in sorted(folder.glob("*.toml")))
    return flatten(bundles for bundles, _ in parts), flatten(problems for _, problems in parts)


def read_agents(folder: Path) -> tuple[tuple[Agent, ...], Problems]:
    """The agents of every agents register file in a folder (*.toml, the file name is the agent)."""
    files = sorted(folder.glob("*.toml"))
    if not files:
        raise ConfigError(f"no agents register file in {folder}")
    parts = tuple(parse_agent_file(str(path), path.stem, read_toml(path)) for path in files)
    return flatten(agents for agents, _ in parts), flatten(problems for _, problems in parts)


def read_network_groups(folder: Path) -> tuple[tuple[NetworkGroup, ...], Problems]:
    """The groups of every networks register file in a folder (*.toml, the file name is the key)."""
    files = sorted(folder.glob("*.toml"))
    if not files:
        raise ConfigError(f"no networks register file in {folder}")
    parts = tuple(parse_network_group_file(str(path), path.stem, read_toml(path)) for path in files)
    return flatten(groups for groups, _ in parts), flatten(problems for _, problems in parts)


def read_dev_kits(folder: Path) -> tuple[tuple[DevKit, ...], Problems]:
    """The languages of every dev-kits register file in a folder (*.toml, the file name is the language)."""
    parts = tuple(parse_dev_kit_file(str(path), path.stem, read_toml(path)) for path in sorted(folder.glob("*.toml")))
    return flatten(kits for kits, _ in parts), flatten(problems for _, problems in parts)


def read_claude_policy(path: Path) -> ClaudePolicy:
    """Parse share/claude-settings.toml, raising ConfigError if it is invalid."""
    document = read_toml(path)
    problems = claude_policy_problems(document)
    if problems:
        raise ConfigError(f"invalid {path}: " + "; ".join(problems))
    return ClaudePolicy(*(document.get(level, {}) for level in CLAUDE_POLICY_LEVELS))


def read_text(path: Path) -> str:
    """Read a text file, raising ConfigError on failure."""
    try:
        return path.read_text(encoding="utf-8")
    except OSError as error:
        raise ConfigError(f"cannot read {path}: {error}") from error


def read_document(path: Path, variables: Mapping[str, str]) -> tuple[str, Table]:
    """A TOML file, with its variables replaced, and its path as source name."""
    document: Table = substituted(variables, read_toml(path))
    return str(path), document


def parse_named_document(named: tuple[str, Table]) -> Parsed:
    """Parse a (source name, document) pair."""
    return parse_toml_document(*named)


def config_guard(project_path: str | None) -> Parsed:
    """A Claude deny rule on the config file, when it lives inside the project (path relative to its root)."""
    if project_path is None:
        return Parsed(SandboxConfig(), ())
    segments = project_path.split("/")
    if not CONFIG_PROJECT_PATH.fullmatch(project_path) or any(segment in (".", "..") for segment in segments):
        return only_problems((f"config path inside the project: invalid path {project_path!r}",))
    return Parsed(SandboxConfig(claude=ClaudePermissions(deny=(f"Edit(./{project_path})",))), ())


def load_config(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    base: Path,
    config: Path,
    variables: Mapping[str, str],
    required_claude: Table,
    catalog: Catalog,
    smart: SmartRegisters,
    guard: Parsed,
    agents: tuple[Agent, ...] = (),
    agent: str | None = None,
) -> Parsed:
    """Required Claude permissions + config guard + base TOML + config + tool and smart rules, merged and checked."""
    base_claude = Parsed(SandboxConfig(claude=claude_permissions_of(required_claude)), ())
    build: Callable[[Iterable[Path]], Parsed] = pipe(
        partial(map, partial(read_document, variables=variables)),
        partial(map, parse_named_document),
        partial(chain, (base_claude, guard)),
        combine,
        partial(with_tools, catalog),
        partial(with_dev_kits, smart.dev_kits),
        partial(with_agents, agents, agent),
        with_vcs,
        partial(with_networks, smart.networks),
        partial(with_smart, smart.websearch),
        checked,
    )
    return build((base, config))


def read_project_name(config: Path) -> tuple[str | None, Problems]:
    """The validated project name of a config file."""
    return project_name_of(str(config), read_toml(config))


def resolve_digest(image: str) -> str:
    """The registry digest of image, via docker buildx (never falls back to the tag)."""
    try:
        result = subprocess.run(
            ("docker", "buildx", "imagetools", "inspect", image), capture_output=True, text=True, check=False
        )
    except FileNotFoundError as error:
        raise ConfigError("docker not found: needed to pin tool images by digest") from error
    lines = (line.split() for line in result.stdout.splitlines() if line.startswith("Digest:"))
    digest = next((fields[1] for fields in lines if len(fields) == 2), "")
    if result.returncode != 0 or not IMAGE_DIGEST.fullmatch(digest):
        raise ConfigError(f"cannot resolve the digest of {image} (network? buildx?): {result.stderr.strip()}")
    print(f"   {image} -> {digest}", file=sys.stderr)
    return digest


@dataclass(frozen=True)
class Project:
    """A config merged with the base, the tool catalog and the registers, every check passed."""

    name: str
    config: SandboxConfig
    catalog: Catalog
    groups: tuple[NetworkGroup, ...]
    claude_policy: ClaudePolicy
    dev_kit_tools: tuple[Tool, ...] = ()
    dev_kit_env: tuple[str, ...] = ()
    dev_kit_context: tuple[str, ...] = ()
    dev_kit_mounts: tuple[str, ...] = ()
    agent: str = DEFAULT_AGENTS[0]
    agent_version: str = ""
    agent_settings: str = ""
    sbx_agent: str = ""
    agent_secret: str = ""


def project_tools(loaded: Project) -> tuple[Tool, ...]:
    """Every tool of the sandbox: the dev-kits' first, then the catalog's with their requirements."""
    return (*loaded.dev_kit_tools, *resolved_tools(loaded.catalog, loaded.config.tools))


def load_project(  # pylint: disable=too-many-locals,too-many-arguments,too-many-positional-arguments
    base: Path,
    tools_catalog: Path,
    config: Path,
    claude_policy: ClaudePolicy,
    config_project_path: str | None = None,
    agent: str | None = None,
) -> tuple[Project | None, Problems]:
    """The config merged with every input and checked, or None and the problems.

    config_project_path: the config's path relative to the project root, when it lives in the
    project; the agent is then denied editing it. agent: the sandbox's agent (default: the
    first enabled); only its register rules are added.
    """
    project, name_problems_ = read_project_name(config)
    if project is None:
        return None, name_problems_
    catalog, catalog_problems = parse_catalog(str(tools_catalog), read_toml(tools_catalog))
    register, register_problems = read_register(SAFE_WEBSEARCH_TOPICS)
    bundles, bundle_problems = read_bundles(SAFE_WEBSEARCH_BUNDLES, register)
    groups, group_problems = read_network_groups(NETWORKS_REGISTER)
    dev_kits, dev_kit_problems = read_dev_kits(DEV_KITS_REGISTER)
    agents, agent_problems = read_agents(AGENTS_REGISTER)
    raw_config = read_toml(config)
    with_project = substituted({PROJECT_VARIABLE: project}, raw_config)
    variables = {PROJECT_VARIABLE: project, **repository_variables(with_project)}
    variable_problems = undefined_variable_problems(str(config), raw_config, variables)
    smart = SmartRegisters(Websearch(register, bundles), groups, dev_kits)
    guard = config_guard(config_project_path)
    parsed = load_config(base, config, variables, claude_policy.required, catalog, smart, guard, agents, agent)
    forbidden = forbidden_permission_problems(parsed.config.claude, claude_policy.forbidden)
    valid_kits = not (parsed.problems or dev_kit_problems)
    kit_tools = dev_kit_tools(dev_kits, parsed.config.dev_kits) if valid_kits else ()
    parts = chosen_parts(dev_kits, parsed.config.dev_kits) if valid_kits else ()
    problems = (
        catalog_problems
        + register_problems
        + bundle_problems
        + group_problems
        + dev_kit_problems
        + agent_problems
        + variable_problems
        + parsed.problems
        + forbidden
        + dev_kit_tool_collisions(catalog, kit_tools)
        + dev_kit_requirement_problems(dev_kits, resolved_tools(catalog, parsed.config.tools), parsed.config.dev_kits)
        + skill_requirement_problems(parsed.config.skills, parsed.config.dev_kits)
    )
    selected = agent or (parsed.config.agents[0] if parsed.config.agents else DEFAULT_AGENTS[0])
    settings_file = AGENT_SETTINGS.get(selected)
    settings = read_toml(settings_file) if settings_file else {}
    settings_problems = managed_settings_problems(settings, Context(str(settings_file), "")) if settings_file else ()
    problems = problems + settings_problems
    if problems:
        return None, problems
    return (
        Project(
            project,
            parsed.config,
            catalog,
            groups,
            claude_policy,
            kit_tools,
            dev_kit_env(project, parts),
            dev_kit_context(project, parts),
            dev_kit_mounts(parts),
            selected,
            agent_version(agents, parsed.config.agent_versions, selected),
            managed_config(settings, config_project_path) if settings_file else "",
            next((entry.sbx_agent for entry in agents if entry.name == selected), selected),
            next((entry.secret for entry in agents if entry.name == selected), ""),
        ),
        (),
    )


# --- Query: the merged config's values, for the chol commands -------------------

LIB = Path(__file__).resolve().parent
DEFAULT_BASE = LIB / "policy.base.toml"
DEFAULT_TOOLS = LIB / "tools.toml"
DEFAULT_CLAUDE_POLICY = LIB.parent / "share" / "claude-settings.toml"
# The managed settings of an agent Chol installs itself (written by the kit, root-owned)
AGENT_SETTINGS: Mapping[str, Path] = {"vibe": LIB.parent / "share" / "vibe-settings.toml"}


def tool_entry(tool: Tool) -> str:
    """The "name|kind|spec|command" form: kind is uv, go or image."""
    kind, spec = (
        ("uv", tool.uv_tool) if tool.uv_tool else ("go", tool.go_install) if tool.go_install else ("image", tool.image)
    )
    return f"{tool.name}|{kind}|{spec or ''}|{tool.command or tool.name}"


def network_rule_entries(policy: NetworkPolicy) -> tuple[str, ...]:
    """Every network rule, "decision|host" (or IP range) or "decision|host|METHOD|path": what sbx is given."""
    return (
        *(f"allow|{value}" for value in chain(policy.allow_hosts, policy.allow_networks)),
        *(f"deny|{value}" for value in chain(policy.deny_hosts, policy.deny_networks)),
        *map(http_rule_entry, policy.http_rules),
    )


def project_entries(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    project: ProjectSettings,
    name: str,
    agents: tuple[str, ...] = (),
    agent: str = "",
    version: str = "",
    sbx_agent: str = "",
    secret: str = "",
) -> tuple[str, ...]:
    """The "key=value" entries of the project settings (all present once missing_project_settings passed)."""
    repository = project.repository or Repository("", "")
    github = project.vcs_provider == "github"
    return (
        f"name={name}",
        f"agent={agent or (agents[0] if agents else DEFAULT_AGENTS[0])}",
        f"agent_version={version}",
        f"agent_command={VIBE_BIN if agent == 'vibe' else ''}",
        f"agent_sbx={sbx_agent or agent or (agents[0] if agents else DEFAULT_AGENTS[0])}",
        f"agent_secret={secret}",
        *(f"enabled={enabled}" for enabled in agents or DEFAULT_AGENTS),
        f"vcs_provider={project.vcs_provider or 'none'}",
        f"repo_url={repository.url}",
        f"repo_slug={repository.slug}",
        f"git_name={(project.git_name or '') if github else ''}",
        f"git_email={(project.git_email or '') if github else ''}",
    )


def skill_package_entries(skill: Skill) -> tuple[str, ...]:
    """How chol create installs a skill's packages: "skill|role|value" entries. The first
    dependency is the uv tool (install), the others are added to its environment (with) and
    their commands exposed (executables); overrides replace packages in the whole tree."""
    if not skill.dependencies:
        return ()
    first, *others = skill.dependencies
    return (
        f"{skill.name}|install|{first.spec}",
        *(f"{skill.name}|with|{package.spec}" for package in others),
        *(f"{skill.name}|executables|{package.name}" for package in others),
        *(f"{skill.name}|override|{package.spec}" for package in skill.overrides),
    )


def skill_build_entries(skill: Skill) -> tuple[str, ...]:
    """What the sandbox gets of a skill at creation: its packages (a change needs a recreate)."""
    return tuple(
        f"skill {skill.name}: {role} {value}" for role, value in (
            *(("requires", required) for required in skill.requires),
            *(("dependency", package.spec) for package in skill.dependencies),
            *(("override", package.spec) for package in skill.overrides),
        )
    )


def skill_entry(skill: Skill) -> str:
    """The "name|owner/repo|path|commit" form (empty path = the repository root, empty commit = the latest)."""
    return f"{skill.name}|{skill.repo}|{skill.path}|{skill.commit}"


def tool_build_entries(tool: Tool) -> tuple[str, ...]:
    """What the sandbox gets of a tool at creation: install method, copied paths and links."""
    if tool.image:
        method = f"image {tool.image}"
    elif tool.uv_tool:
        method = f"uv {tool.uv_tool}"
    else:
        method = f"go {tool.go_install or ''}"
    command = f" (command {tool.command})" if tool.command and tool.command != tool.name else ""
    return (
        f"tool {tool.name}: {method}{command}",
        *(f"tool {tool.name}: copy {step.source} -> {step.target}" for step in tool.copies),
        *(f"tool {tool.name}: link {step.link} -> {step.target}" for step in tool.links),
    )


def short_digest(text: str) -> str:
    """A short sha256 of text, to tell two versions of a file apart."""
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def build_entries(loaded: Project, kit_templates: Iterable[str]) -> tuple[str, ...]:
    """Everything fixed when the sandbox is created (chol create), one readable entry each:
    the tools, the version control and git identity, and the kit templates. A change in
    any of them needs a recreate (chol destroy + chol create), not chol apply."""
    project = loaded.config.project
    github = project.vcs_provider == "github"
    repository = project.repository.url if github and project.repository else ""
    return (
        *chain.from_iterable(map(tool_build_entries, project_tools(loaded))),
        *chain.from_iterable(map(skill_build_entries, loaded.config.skills)),
        f"agents: {loaded.agent}",
        *((f"agent version: {loaded.agent_version}",) if loaded.agent_version else ()),
        *((f"agent image: {loaded.sbx_agent}",) if loaded.sbx_agent != loaded.agent else ()),
        *((f"agent settings: {short_digest(loaded.agent_settings)}",) if loaded.agent_settings else ()),
        *((f"agent hooks: {short_digest(VIBE_INSTALL_SCRIPT + VIBE_SETUP_SCRIPT)}",) if loaded.agent == "vibe" else ()),
        f"vcs: {project.vcs_provider or 'none'}{' ' + repository if repository else ''}",
        *((f"git identity: {project.git_name or ''} <{project.git_email or ''}>",) if github else ()),
        *(f"env: {entry}" for entry in loaded.dev_kit_env),
        f"dev-kit notes: {short_digest(chr(10).join(loaded.dev_kit_context))}",
        *(f"mount: {path} (sandbox only)" for path in loaded.dev_kit_mounts),
        f"kit templates: {short_digest(''.join(kit_templates))}",
    )


def kit_templates() -> tuple[str, ...]:
    """The kit template files, as text."""
    return (read_text(KIT_TEMPLATE / "kit.yaml"), read_text(KIT_TEMPLATE / "context.md"), read_text(KIT_MOUNTS_SCRIPT))


QUERIES: Mapping[str, Callable[[Project], tuple[str, ...]]] = {
    "project": lambda loaded: project_entries(
        loaded.config.project,
        loaded.name,
        loaded.config.agents,
        loaded.agent,
        loaded.agent_version,
        loaded.sbx_agent,
        loaded.agent_secret,
    ),
    "allow-hosts": lambda loaded: tuple(chain(loaded.config.network.allow_hosts, loaded.config.network.allow_networks)),
    "deny-hosts": lambda loaded: tuple(chain(loaded.config.network.deny_hosts, loaded.config.network.deny_networks)),
    "http-rules": lambda loaded: tuple(map(http_rule_entry, loaded.config.network.http_rules)),
    "network-rules": lambda loaded: network_rule_entries(loaded.config.network),
    "tools": lambda loaded: tuple(map(tool_entry, project_tools(loaded))),
    "networks-not-denied": lambda loaded: tuple(
        f"{group.name}|{group.description}" for group in networks_not_denied(loaded.groups, loaded.config)
    ),
    "build": lambda loaded: build_entries(loaded, kit_templates()),
    "env": lambda loaded: loaded.dev_kit_env,
    "skills": lambda loaded: tuple(map(skill_entry, loaded.config.skills)),
    "skill-packages": lambda loaded: tuple(chain.from_iterable(map(skill_package_entries, loaded.config.skills))),
}
JSON_QUERIES: Mapping[str, Callable[[Project], str]] = {
    "claude-settings": lambda loaded: render_claude_settings(
        policy_settings(loaded.claude_policy),
        merge_claude(
            loaded.config.claude,
            kept_recommended(loaded.config.claude, claude_permissions_of(loaded.claude_policy.recommended)),
        ),
    ),
    "claude-required": lambda loaded: render_claude_settings(loaded.claude_policy.required, loaded.config.claude),
    "claude-forbidden": lambda loaded: json.dumps(loaded.claude_policy.forbidden, indent=2) + "\n",
    "agent-settings": lambda loaded: loaded.agent_settings,
}
QUERY_KEYS = (*QUERIES, *JSON_QUERIES)


def query_output(key: str, loaded: Project) -> tuple[bytes | None, Problems]:
    """The query's output: NUL-terminated entries, or the settings JSON. None if a value holds a NUL."""
    if key in JSON_QUERIES:
        return JSON_QUERIES[key](loaded).encode("utf-8"), ()
    entries = QUERIES[key](loaded)
    with_nul = tuple(entry for entry in entries if "\0" in entry)
    if with_nul:
        return None, tuple(f"query {key}: value holds a NUL character: {entry!r}" for entry in with_nul)
    return b"".join(entry.encode("utf-8") + b"\0" for entry in entries), ()


def run_query(key: str, config: Path, config_project_path: str | None = None, agent: str | None = None) -> int:
    """`query` command: print one value list of the merged, checked config."""
    if key not in QUERY_KEYS:
        print(f"ERROR: unknown query {key!r}: use one of {', '.join(QUERY_KEYS)}", file=sys.stderr)
        return 2
    policy = read_claude_policy(DEFAULT_CLAUDE_POLICY)
    loaded, problems = load_project(DEFAULT_BASE, DEFAULT_TOOLS, config, policy, config_project_path, agent)
    if loaded is None:
        return report(problems)
    output, output_problems = query_output(key, loaded)
    if output is None:
        return report(output_problems)
    sys.stdout.buffer.write(output)
    return 0


# --- Kit: the sbx kit folder, for chol create -------------------------------------

KIT_TEMPLATE = LIB.parent / "share" / "kit"
KIT_MOUNTS_SCRIPT = KIT_TEMPLATE / "mounts.py"


def write_kit(config: Path, output: Path, config_project_path: str | None = None, agent: str | None = None) -> Problems:
    """Write <project>.yaml (tool images pinned by digest) and <project>-context.md into output.

    output must be an existing, empty folder: chol create makes it on the host, outside the project.
    """
    policy = read_claude_policy(DEFAULT_CLAUDE_POLICY)
    loaded, problems = load_project(DEFAULT_BASE, DEFAULT_TOOLS, config, policy, config_project_path, agent)
    if loaded is None:
        return problems
    template_kit = read_text(KIT_TEMPLATE / "kit.yaml").replace("__PROJECT__", loaded.name)
    template_context = read_text(KIT_TEMPLATE / "context.md").replace("__PROJECT__", loaded.name)
    marker = (
        single_marker_problems(template_kit, KIT_BUILD_MARKER, str(KIT_TEMPLATE / "kit.yaml"))
        + single_marker_problems(template_kit, KIT_LIFECYCLE_MARKER, str(KIT_TEMPLATE / "kit.yaml"))
        + single_marker_problems(template_context, KIT_DEV_KITS_MARKER, str(KIT_TEMPLATE / "context.md"))
    )
    if marker:
        return marker
    if not output.is_dir() or output.is_symlink() or any(output.iterdir()):
        raise ConfigError(f"kit folder must be an existing, empty folder (not a symlink): {output}")
    tools = project_tools(loaded)
    images = tuple((tool, resolve_digest(tool.image)) for tool in tools if tool.image)
    context = replace_marker(template_context, KIT_DEV_KITS_MARKER, "\n".join(loaded.dev_kit_context))
    mounts = mount_hook(loaded.dev_kit_mounts, read_text(KIT_MOUNTS_SCRIPT))
    vibe_install, vibe_startup = vibe_hooks(loaded.agent, loaded.agent_version)
    lifecycle = kit_lifecycle_block(
        (*vibe_install, *mounts), (*vibe_startup, *mounts), vibe_network_block(loaded.agent)
    )
    build = kit_build_block(images, agent_kit_files(loaded.agent, loaded.agent_settings, context))
    kit = replace_marker(replace_marker(template_kit, KIT_BUILD_MARKER, build), KIT_LIFECYCLE_MARKER, lifecycle)
    (output / f"{loaded.name}.yaml").write_text(kit, encoding="utf-8")
    (output / f"{loaded.name}-context.md").write_text(context, encoding="utf-8")
    return ()


def report(problems: Problems) -> int:
    """Print problems (if any) and return the exit code."""
    if not problems:
        return 0
    print("ERROR: invalid sandbox config:", file=sys.stderr)
    print("\n".join(f"  - {problem}" for problem in problems), file=sys.stderr)
    return 1


def run_name(config: Path) -> int:
    """`name` command: print the validated project name."""
    project, problems = read_project_name(config)
    if project is None:
        return report(problems)
    print(project)
    return 0


USAGE = (
    "usage: render_config.py name CONFIG_TOML"
    f" | query [--agent NAME] {{{'|'.join(QUERY_KEYS)}}} CONFIG_TOML [CONFIG_PATH_IN_PROJECT]"
    " | kit [--agent NAME] CONFIG_TOML KIT_DIR [CONFIG_PATH_IN_PROJECT]"
)


def main(argv: Sequence[str]) -> int:
    """Dispatch the command and return the exit code."""
    command, *arguments = argv[1:] or ("",)
    agent = None
    if command in ("query", "kit") and arguments[:1] == ["--agent"]:
        if len(arguments) < 2 or not TOOL_NAME.fullmatch(arguments[1]):
            print("ERROR: --agent needs an agent name: lowercase letters, digits and '-'", file=sys.stderr)
            return 2
        agent, arguments = arguments[1], arguments[2:]
    try:
        if command == "name" and len(arguments) == 1:
            return run_name(Path(arguments[0]))
        if command == "query" and len(arguments) in (2, 3):
            return run_query(arguments[0], Path(arguments[1]), *(arguments[2:] or (None,)), agent)
        if command == "kit" and len(arguments) in (2, 3):
            return report(write_kit(Path(arguments[0]), Path(arguments[1]), *(arguments[2:] or (None,)), agent))
    except ConfigError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(USAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
