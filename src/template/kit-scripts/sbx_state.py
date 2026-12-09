#!/usr/bin/env python3
"""Compare a sandbox's live network rules with the kit's, and apply the difference.

    python3 -I sbx_state.py plan  SANDBOX scripts/sbx-policy.sh
    python3 -I sbx_state.py apply SANDBOX scripts/sbx-policy.sh
    python3 -I sbx_state.py plan|apply SANDBOX --rules RULES_FILE
    python3 -I sbx_state.py apply SANDBOX --rules RULES_FILE --yes

Desired state: the rule arrays of the rendered sbx-policy.sh (ALLOW_HOSTS,
DENY_HOSTS, HTTP_RULES), or a rules file (`render_config.py query network-rules`,
used by the chol commands: NUL-terminated "decision|host" and
"decision|host|METHOD|path"), checked by check_network_rules.py first. An empty
desired state is refused: it would remove every rule. Actual state: `sbx policy ls SANDBOX --json`, read
every time (no state file). Only the editable local rules scoped to this sandbox
are managed; global, org, kit and default rules are listed, never changed.

plan prints what apply would add (+) and remove (-). apply shows the plan, asks
for confirmation (--yes skips it: chol create, on the sandbox it has just made), adds deny rules first, removes, adds allow rules last, then
plans again: the sandbox must end in sync.

Exit code: 0 in sync (or applied), 1 error, 2 plan found differences, 3 apply
cancelled. Standard library only, Python 3.10+. Runs on the host (needs sbx).
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import ModuleType
from typing import Any

ALL_PATHS = "/**"
HTTPS_PORT = ":443"


# --- Types --------------------------------------------------------------------


@dataclass(frozen=True, order=True)
class Rule:
    """One normalized rule: a host or IP rule (method and path empty), or one HTTP method on one path."""

    decision: str
    resource: str
    method: str = ""
    path: str = ""
    given: str = field(default="", compare=False)  # the value as written in sbx-policy.sh, for the sbx command

    def describe(self) -> str:
        """Human-readable form."""
        if not self.method:
            return f"{self.decision:<5} {self.resource}"
        return f"{self.decision:<5} {self.method} {self.resource}{self.path}"


@dataclass(frozen=True)
class LiveRule:
    """A live sbx rule: its id, and the normalized rules it holds."""

    id: str
    rules: frozenset[Rule]


@dataclass(frozen=True)
class Plan:
    """What apply would do."""

    add: tuple[Rule, ...]
    remove: tuple[LiveRule, ...]
    unchanged: int
    duplicates: frozenset[str]
    unmanaged: tuple[Mapping[str, Any], ...]

    @property
    def in_sync(self) -> bool:
        """Nothing to add or remove."""
        return not self.add and not self.remove


class StateError(Exception):
    """sbx or the policy script could not be read."""


# --- Normalization (pure) -----------------------------------------------------


def normalized_resource(value: str) -> str:
    """Lowercase host, or an IP address or range in CIDR form (1.1.1.1 -> 1.1.1.1/32)."""
    text = value.strip().lower()
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return text


def http_host(host: str) -> str:
    """HTTP rule host: lowercase, ':443' dropped (sbx may or may not keep it)."""
    text = host.strip().lower()
    return text[: -len(HTTPS_PORT)] if text.endswith(HTTPS_PORT) else text


def http_rule(decision: str, host: str, method: str, path: str) -> Rule:
    """A normalized HTTP rule (empty path = all paths)."""
    return Rule(decision, http_host(host), method.upper(), path or ALL_PATHS, host)


# --- Desired state: the rendered sbx-policy.sh (pure, given the checker module) -


def desired_rules(checker: ModuleType, script: str) -> frozenset[Rule]:
    """The rules of a rendered sbx-policy.sh (already checked by check_network_rules.py)."""
    lines = script.split("\n")

    def values(name: str) -> tuple[str, ...]:
        matches = (checker.QUOTED.fullmatch(line) for _, line in checker.array_lines(lines, name))
        return tuple(match.group("text") for match in matches if match is not None)

    hosts = tuple(Rule("allow", normalized_resource(v), given=v) for v in values("ALLOW_HOSTS")) + tuple(
        Rule("deny", normalized_resource(v), given=v) for v in values("DENY_HOSTS")
    )
    http = tuple(http_rule(*entry.split("|")) for entry in values("HTTP_RULES") if entry.count("|") == 3)
    return frozenset(hosts + http)


def entry_rule(entry: str) -> Rule | None:
    """One rules-file entry, or None if it has neither 2 nor 4 fields."""
    fields = entry.split("|")
    if len(fields) == 2:
        return Rule(fields[0], normalized_resource(fields[1]), given=fields[1])
    if len(fields) == 4:
        return http_rule(*fields)
    return None


def desired_rules_of_entries(data: str) -> frozenset[Rule]:
    """The rules of a rules file (already checked by check_network_rules.py)."""
    entries = data.split("\0")
    if entries[-1]:
        raise StateError("rules file: last entry not NUL-terminated (truncated?)")
    rules = tuple(map(entry_rule, entries[:-1]))
    if any(rule is None for rule in rules):
        raise StateError("rules file: an entry has neither 2 nor 4 '|'-separated fields")
    return frozenset(rule for rule in rules if rule is not None)


# --- Actual state: sbx policy ls --json (pure, given the parsed JSON) ---------


def is_managed(rule: Mapping[str, Any], sandbox: str) -> bool:
    """An editable local network or HTTP rule scoped to this sandbox: what sbx-policy.sh adds."""
    return (
        rule.get("scope") == f"sandbox:{sandbox}"
        and rule.get("layer") == "local"
        and rule.get("editable") is True
        and rule.get("resource_type") in ("network", "http")
    )


def live_rule(rule: Mapping[str, Any]) -> LiveRule:
    """The normalized rules of one live sbx rule."""
    decision = str(rule.get("decision", "")).lower()
    if rule.get("resource_type") == "http":
        rules = frozenset(
            http_rule(decision, str(target.get("host", "")), str(method), str(target.get("path") or ""))
            for method in rule.get("methods") or ()
            for target in rule.get("http_targets") or ()
        )
    else:
        rules = frozenset(Rule(decision, normalized_resource(str(r))) for r in rule.get("resources") or ())
    return LiveRule(str(rule.get("id", "")), rules)


def network_rules(document: Any) -> tuple[Mapping[str, Any], ...]:
    """The network and HTTP rules of `sbx policy ls --json` (filesystem rules dropped)."""
    if not isinstance(document, Mapping) or not isinstance(document.get("rules"), list):
        raise StateError("unexpected output of 'sbx policy ls --json': no 'rules' list")
    return tuple(
        rule for rule in document["rules"] if isinstance(rule, Mapping) and rule.get("resource_type") in ("network", "http")
    )


# --- Plan (pure) --------------------------------------------------------------


def plan_of(desired: frozenset[Rule], live: Sequence[Mapping[str, Any]], sandbox: str) -> Plan:
    """Keep each live rule whose rules are all desired and not yet covered; remove the others; add the rest."""
    managed = tuple(live_rule(rule) for rule in live if is_managed(rule, sandbox))
    kept: list[LiveRule] = []
    removed: list[LiveRule] = []
    covered: set[Rule] = set()
    for rule in sorted(managed, key=lambda r: (sorted(r.rules), r.id)):
        if rule.rules and rule.rules <= desired and not rule.rules <= covered:
            kept.append(rule)
            covered |= rule.rules
        else:
            removed.append(rule)
    return Plan(
        add=tuple(sorted(desired - covered)),
        remove=tuple(removed),
        unchanged=len(kept),
        duplicates=frozenset(rule.id for rule in removed if rule.rules and rule.rules <= covered),
        unmanaged=tuple(rule for rule in live if not is_managed(rule, sandbox)),
    )


def plan_lines(plan: Plan, sandbox: str) -> tuple[str, ...]:
    """The plan, as printed."""
    unmanaged = tuple(
        f"  {rule.get('decision', '?'):<5} {', '.join(map(str, rule.get('resources') or ()))}"
        f"  ({rule.get('scope', '?')}, {rule.get('origin', '?')})"
        for rule in plan.unmanaged
    )
    return (
        *(f"+ {rule.describe()}" for rule in plan.add),
        *(
            f"- {rule.describe()}   [{live.id}]{'  (duplicate)' if live.id in plan.duplicates else ''}"
            for live in plan.remove
            for rule in sorted(live.rules)
        ),
        *(f"- (empty rule)   [{live.id}]" for live in plan.remove if not live.rules),
        *((f"Not managed here (left as is): {len(unmanaged)} rule(s)", *unmanaged) if unmanaged else ()),
        (
            f"In sync: {plan.unchanged} rule(s) of sandbox '{sandbox}' match the desired rules."
            if plan.in_sync
            else f"Plan for sandbox '{sandbox}': {len(plan.add)} to add, {len(plan.remove)} to remove, "
            f"{plan.unchanged} unchanged."
        ),
    )


# --- sbx commands (pure) ------------------------------------------------------


def add_command(rule: Rule, sandbox: str) -> tuple[str, ...]:
    """The sbx command that adds a rule (no --path for all paths, as sbx-policy.sh does)."""
    base = ("sbx", "policy", rule.decision, "network", "--sandbox", sandbox, rule.given or rule.resource)
    if not rule.method:
        return base
    return base + ("--method", rule.method) + (("--path", rule.path) if rule.path != ALL_PATHS else ())


def remove_command(rule: LiveRule, sandbox: str) -> tuple[str, ...]:
    """The sbx command that removes a live rule by id."""
    return ("sbx", "policy", "rm", "network", "--sandbox", sandbox, "--id", rule.id, "--force")


def apply_commands(plan: Plan, sandbox: str) -> tuple[tuple[str, ...], ...]:
    """Never more open than needed: new deny rules, removals (allow rules first), then the rest, allow rules last.

    A rule that a removed rule already holds is added after the removal: sbx refuses an identical rule.
    """
    removed_rules = frozenset(rule for live in plan.remove for rule in live.rules)
    early_denies = tuple(r for r in plan.add if r.decision == "deny" and r not in removed_rules)
    late_denies = tuple(r for r in plan.add if r.decision == "deny" and r in removed_rules)
    allows = tuple(r for r in plan.add if r.decision != "deny")
    removals = sorted(plan.remove, key=lambda live: not any(r.decision == "allow" for r in live.rules))
    return (
        *(add_command(rule, sandbox) for rule in early_denies),
        *(remove_command(live, sandbox) for live in removals),
        *(add_command(rule, sandbox) for rule in late_denies + allows),
    )


# --- Input / output -----------------------------------------------------------


def load_checker(scripts: Path) -> ModuleType:
    """check_network_rules.py, loaded from its path (python -I does not add the script folder to sys.path)."""
    path = scripts / "check_network_rules.py"
    spec = spec_from_file_location("check_network_rules", path)
    if spec is None or spec.loader is None:
        raise StateError(f"cannot load {path}")
    module = module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up there
    spec.loader.exec_module(module)
    return module


def run_sbx(command: Iterable[str]) -> str:
    """Run an sbx command and return its output."""
    args = tuple(command)
    try:
        result = subprocess.run(args, capture_output=True, text=True, check=False)
    except FileNotFoundError as error:
        raise StateError("sbx not found: run this on the host") from error
    if result.returncode != 0:
        raise StateError(f"{' '.join(args)} failed: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout


@dataclass(frozen=True)
class Desired:
    """Where the desired rules come from: a rendered sbx-policy.sh, or a rules file."""

    path: Path
    rules_file: bool = False


def read_desired(source: Desired) -> frozenset[Rule]:
    """The desired rules; never empty."""
    try:
        text = source.path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise StateError(f"cannot read {source.path}: {error}") from error
    rules = desired_rules_of_entries(text) if source.rules_file else desired_rules(load_checker(source.path.parent), text)
    if not rules:
        raise StateError(f"no rule in {source.path}: refusing to remove every rule of the sandbox")
    return rules


def current_plan(sandbox: str, source: Desired) -> Plan:
    """Read both states and compare them."""
    desired = read_desired(source)
    try:
        document = json.loads(run_sbx(("sbx", "policy", "ls", sandbox, "--json")))
    except json.JSONDecodeError as error:
        raise StateError(f"'sbx policy ls {sandbox} --json' did not print JSON: {error}") from error
    return plan_of(desired, network_rules(document), sandbox)


def confirmed() -> bool:
    """Ask on the terminal; anything but y/yes cancels."""
    try:
        with open("/dev/tty", encoding="utf-8") as tty:
            print("Apply these changes? [y/N] ", end="", flush=True)
            return tty.readline().strip().lower() in ("y", "yes")
    except OSError:
        print("No terminal to confirm on: nothing applied.", file=sys.stderr)
        return False


def plan_command(sandbox: str, source: Desired) -> int:
    """`plan`: print the differences."""
    plan = current_plan(sandbox, source)
    print("\n".join(plan_lines(plan, sandbox)))
    return 0 if plan.in_sync else 2


def apply_command(sandbox: str, source: Desired, assume_yes: bool = False) -> int:
    """`apply`: print the plan, confirm (unless assume_yes), run it, check the result."""
    plan = current_plan(sandbox, source)
    print("\n".join(plan_lines(plan, sandbox)))
    if plan.in_sync:
        return 0
    if not assume_yes and not confirmed():
        print("Cancelled: nothing applied.")
        return 3
    for command in apply_commands(plan, sandbox):
        print("  " + " ".join(command))
        run_sbx(command)
    after = current_plan(sandbox, source)
    if not after.in_sync:
        print("\n".join(plan_lines(after, sandbox)), file=sys.stderr)
        raise StateError("still not in sync after apply (listed above)")
    print(f"Applied: sandbox '{sandbox}' matches the desired rules ({after.unchanged} rules).")
    return 0


USAGE = "usage: sbx_state.py plan|apply SANDBOX (SBX_POLICY_SH | --rules RULES_FILE) | apply SANDBOX --rules RULES_FILE --yes"


def main(argv: Sequence[str]) -> int:
    """Dispatch the command and return the exit code."""
    command, *arguments = argv[1:] or ("",)
    commands = {"plan": plan_command, "apply": apply_command}
    if command in commands and len(arguments) == 2:
        source = Desired(Path(arguments[1]))
    elif command in commands and len(arguments) == 3 and arguments[1] == "--rules":
        source = Desired(Path(arguments[2]), rules_file=True)
    elif command == "apply" and len(arguments) == 4 and arguments[1] == "--rules" and arguments[3] == "--yes":
        source = Desired(Path(arguments[2]), rules_file=True)
    else:
        print(USAGE, file=sys.stderr)
        return 1
    try:
        if command == "apply" and len(arguments) == 4:
            return apply_command(arguments[0], source, assume_yes=True)
        return commands[command](arguments[0], source)
    except StateError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
