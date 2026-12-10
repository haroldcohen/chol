"""Check that the project's Claude settings contain the required sandbox settings.

The project's ``.claude/settings.json`` must contain at least everything from the
reference REQUIRED_JSON (the config's merged settings, written by the chol
commands with `render_config.py query claude-required`): every allow/ask/deny
rule, and the same value for every other setting.
Neither ``.claude/settings.json`` nor ``.claude/settings.local.json`` may hold a
forbidden setting from FORBIDDEN_JSON (`render_config.py query claude-forbidden`):
a key of `keys` (dotted, e.g. env.ANTHROPIC_BASE_URL) whatever its value, or a
value listed under `values` (a forbidden value, or a forbidden list entry).
``.claude/settings.local.json`` must not turn off disableBypassPermissionsMode.

Always run in isolated mode, so nothing is imported from the (sandbox-writable)
project folder:

    python3 -I check_claude_settings.py PROJECT_ROOT --required REQUIRED_JSON --forbidden FORBIDDEN_JSON

Requires Python 3.10+. Standard library only.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from functools import partial, reduce
from itertools import chain
from pathlib import Path
from typing import Any, TypeAlias

Json: TypeAlias = "dict[str, Json] | list[Json] | str | int | float | bool | None"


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


# --- Domain types -------------------------------------------------------------


@dataclass(frozen=True)
class Violation:
    """A required setting that the project's settings do not satisfy."""

    location: str
    problem: str

    def __str__(self) -> str:
        return f"{self.location}: {self.problem}"


Violations: TypeAlias = tuple[Violation, ...]


@dataclass(frozen=True)
class SettingsPaths:
    """Where the reference and the project's settings live."""

    required: Path
    forbidden: Path
    settings: Path
    local: Path


@dataclass(frozen=True)
class SettingsDocuments:
    """The parsed content of the files in SettingsPaths."""

    required: Json
    forbidden: Json
    settings: Json
    local: Json


@dataclass(frozen=True)
class Report:
    """Outcome of the check, ready to print."""

    passed: bool
    text: str


class SettingsError(Exception):
    """A settings file is missing or is not valid JSON."""


# --- Input (the only impure part, besides main) -------------------------------


def settings_paths(project_root: Path, required: Path, forbidden: Path) -> SettingsPaths:
    """The references, and the project's settings files under project_root."""
    return SettingsPaths(
        required=required,
        forbidden=forbidden,
        settings=project_root / ".claude" / "settings.json",
        local=project_root / ".claude" / "settings.local.json",
    )


def read_json(path: Path) -> Json:
    """Parse a JSON file, raising SettingsError if it is missing or invalid."""
    try:
        document: Json = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise SettingsError(f"{path} not found") from error
    except (OSError, ValueError) as error:
        raise SettingsError(f"cannot read {path}: {error}") from error
    return document


def read_optional_json(path: Path) -> Json:
    """Parse a JSON file, or return an empty object if it does not exist."""
    return read_json(path) if path.exists() else {}


def load_documents(paths: SettingsPaths) -> SettingsDocuments:
    """Read the reference, the project's settings and its optional local settings."""
    return SettingsDocuments(
        required=read_json(paths.required),
        forbidden=read_json(paths.forbidden),
        settings=read_json(paths.settings),
        local=read_optional_json(paths.local),
    )


# --- Requirement matching (pure) ----------------------------------------------


def flatten(groups: Iterable[Violations]) -> Violations:
    """Concatenate groups of violations into one tuple."""
    return tuple(chain.from_iterable(groups))


def child_location(parent: str, key: str) -> str:
    """Dotted location of key under parent ("" is the document root)."""
    return f"{parent}.{key}" if parent else key


def is_informative_key(key: str) -> bool:
    """Keys such as $schema describe the file and are not requirements."""
    return key.startswith("$")


def violations_for_entry(actual: dict[str, Json], location: str, key: str, required_value: Json) -> Violations:
    """Violations for one required key of an object."""
    entry_location = child_location(location, key)
    if key not in actual:
        return (Violation(entry_location, "missing"),)
    return unmet_requirements(required_value, actual[key], entry_location)


def unmet_object_requirements(required: dict[str, Json], actual: Json, location: str) -> Violations:
    """Every required key must exist in actual and satisfy its own requirements."""
    if not isinstance(actual, dict):
        return (Violation(location or "/", "expected an object"),)
    return flatten(
        violations_for_entry(actual, location, key, required_value)
        for key, required_value in required.items()
        if not is_informative_key(key)
    )


def unmet_list_requirements(required: list[Json], actual: Json, location: str) -> Violations:
    """Every required item must appear in actual; extra items are allowed."""
    if not isinstance(actual, list):
        return (Violation(location, "expected a list"),)
    return tuple(Violation(location, f"missing {json.dumps(item)}") for item in required if item not in actual)


def unmet_value_requirement(required: Json, actual: Json, location: str) -> Violations:
    """A required scalar must be equal in actual."""
    if required == actual:
        return ()
    return (Violation(location, f"expected {json.dumps(required)}, found {json.dumps(actual)}"),)


def unmet_requirements(required: Json, actual: Json, location: str = "") -> Violations:
    """Everything in required that actual does not contain, as violations."""
    if isinstance(required, dict):
        return unmet_object_requirements(required, actual, location)
    if isinstance(required, list):
        return unmet_list_requirements(required, actual, location)
    return unmet_value_requirement(required, actual, location)


# --- Local overrides (pure) ---------------------------------------------------


@dataclass(frozen=True)
class ForbiddenOverride:
    """A permissions key that settings.local.json must not set to a forbidden value."""

    key: str
    is_forbidden: Callable[[Json], bool]
    problem: str


FORBIDDEN_LOCAL_OVERRIDES: tuple[ForbiddenOverride, ...] = (
    ForbiddenOverride("disableBypassPermissionsMode", lambda value: value != "disable", 'must stay "disable"'),
)


def permissions_of(settings: Json) -> dict[str, Json]:
    """The permissions object of a settings document, or an empty one."""
    permissions = settings.get("permissions", {}) if isinstance(settings, dict) else {}
    return permissions if isinstance(permissions, dict) else {}


def bypass_override_violations(local_path: Path, local_settings: Json) -> Violations:
    """Violations for settings.local.json entries that re-enable bypass mode."""
    permissions = permissions_of(local_settings)
    return tuple(
        Violation(f"{local_path} permissions.{rule.key}", rule.problem)
        for rule in FORBIDDEN_LOCAL_OVERRIDES
        if rule.key in permissions and rule.is_forbidden(permissions[rule.key])
    )


# --- Forbidden settings (pure) -------------------------------------------------

MISSING = object()


def value_at(document: Json, dotted: str) -> object:
    """The value at a dotted key path (env.ANTHROPIC_BASE_URL), or MISSING."""
    return reduce(
        lambda node, key: node.get(key, MISSING) if isinstance(node, dict) else MISSING, dotted.split("."), document
    )


def forbidden_value_paths(table: Json, location: str = "") -> tuple[tuple[str, list[Json]], ...]:
    """The (dotted key, forbidden values) leaves of the `values` table."""
    if not isinstance(table, dict):
        return ()
    return tuple(
        chain.from_iterable(
            forbidden_value_paths(value, child_location(location, key))
            if isinstance(value, dict)
            else ((child_location(location, key), value if isinstance(value, list) else [value]),)
            for key, value in table.items()
        )
    )


def same_value(first: object, second: object) -> bool:
    """Equal and of the same type (true is not 1)."""
    return type(first) is type(second) and first == second


def forbidden_hits(value: object, forbidden_values: Sequence[Json]) -> tuple[Json, ...]:
    """The forbidden values a setting holds: itself, or its list items."""
    if value is MISSING:
        return ()
    items = value if isinstance(value, list) else (value,)
    return tuple(item for item in items if any(same_value(item, banned) for banned in forbidden_values))


def forbidden_violations(path: Path, settings: Json, forbidden: Json) -> Violations:
    """Forbidden keys and values present in one settings document."""
    table = forbidden if isinstance(forbidden, dict) else {}
    keys = table.get("keys", [])
    key_violations = tuple(
        Violation(f"{path} {key}", "forbidden setting")
        for key in (keys if isinstance(keys, list) else [])
        if isinstance(key, str) and value_at(settings, key) is not MISSING
    )
    value_violations = tuple(
        Violation(f"{path} {location}", f"{json.dumps(hit)} is forbidden")
        for location, banned in forbidden_value_paths(table.get("values", {}))
        for hit in forbidden_hits(value_at(settings, location), banned)
    )
    return key_violations + value_violations


# --- Check pipeline (pure once documents are loaded) ---------------------------


def collect_violations(paths: SettingsPaths, documents: SettingsDocuments) -> Violations:
    """Unmet requirements, forbidden settings in both files, and forbidden local overrides."""
    return (
        unmet_requirements(documents.required, documents.settings)
        + forbidden_violations(paths.settings, documents.settings, documents.forbidden)
        + forbidden_violations(paths.local, documents.local, documents.forbidden)
        + bypass_override_violations(paths.local, documents.local)
    )


def render_report(paths: SettingsPaths, violations: Violations) -> Report:
    """Turn violations into a printable report."""
    if not violations:
        return Report(
            passed=True, text=f"OK    {paths.settings} contains the required sandbox settings, none forbidden"
        )
    lines = (
        f"ERROR: the project's Claude settings break the sandbox settings ({paths.settings.parent}):",
        *(f"  - {violation}" for violation in violations),
        "Add the missing entries and remove the forbidden ones listed above"
        " ('chol settings' prints the settings to use).",
    )
    return Report(passed=False, text="\n".join(lines))


def check_settings(paths: SettingsPaths) -> Report:
    """Load the settings files, compare them and build the report."""
    check: Callable[[SettingsPaths], Report] = pipe(
        load_documents,
        partial(collect_violations, paths),
        partial(render_report, paths),
    )
    return check(paths)


# --- Entry point ----------------------------------------------------------------


def main(argv: Sequence[str]) -> int:
    """Run the check and return the process exit code."""
    arguments = tuple(argv[1:])
    if len(arguments) != 5 or arguments[1] != "--required" or arguments[3] != "--forbidden":
        usage = "usage: check_claude_settings.py PROJECT_ROOT --required REQUIRED_JSON --forbidden FORBIDDEN_JSON"
        print(usage, file=sys.stderr)
        return 2
    try:
        report = check_settings(settings_paths(Path(arguments[0]), Path(arguments[2]), Path(arguments[4])))
    except SettingsError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(report.text, file=sys.stdout if report.passed else sys.stderr)
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
