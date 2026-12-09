"""Check that the project's Claude settings contain the required sandbox settings.

The project's ``.claude/settings.json`` must contain at least everything from the
generated reference ``.sbx/<project>/claude-settings.required.json``: every
allow/ask/deny rule, and the same value for every other setting.
``.claude/settings.local.json`` must not re-enable bypass (YOLO) mode.

Always run in isolated mode, so nothing is imported from the (sandbox-writable)
project folder:

    python3 -I scripts/check_claude_settings.py [PROJECT_ROOT]
    python3 -I check_claude_settings.py PROJECT_ROOT --required REQUIRED_JSON

The reference is the kit's .sbx/<project>/claude-settings.required.json, or
REQUIRED_JSON (the chol commands pass the config's merged settings,
`render_config.py query claude-settings`).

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

PROJECT = "__PROJECT__"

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
    settings: Path
    local: Path
    required_is_temporary: bool = False  # a file the caller deletes: not worth pointing to


@dataclass(frozen=True)
class SettingsDocuments:
    """The parsed content of the files in SettingsPaths."""

    required: Json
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


def settings_paths(project_root: Path, required: Path | None = None) -> SettingsPaths:
    """Locate the reference (the kit's, unless given) and the project's settings files under project_root."""
    return SettingsPaths(
        required=required or project_root / ".sbx" / PROJECT / "claude-settings.required.json",
        required_is_temporary=required is not None,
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
    ForbiddenOverride("defaultMode", lambda value: value == "bypassPermissions", 'must not be "bypassPermissions"'),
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


# --- Check pipeline (pure once documents are loaded) ---------------------------


def collect_violations(paths: SettingsPaths, documents: SettingsDocuments) -> Violations:
    """All unmet requirements plus forbidden local overrides."""
    return unmet_requirements(documents.required, documents.settings) + bypass_override_violations(
        paths.local, documents.local
    )


def render_report(paths: SettingsPaths, violations: Violations) -> Report:
    """Turn violations into a printable report."""
    if not violations:
        return Report(passed=True, text=f"OK    {paths.settings} contains the required sandbox settings")
    lines = (
        f"ERROR: {paths.settings} does not contain the required sandbox settings:",
        *(f"  - {violation}" for violation in violations),
        "Add the missing entries listed above."
        if paths.required_is_temporary
        else f"Merge the missing entries from {paths.required}.",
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


def default_project_root() -> Path:
    """The project root, assuming this script lives in <root>/scripts/."""
    return Path(__file__).resolve().parent.parent


def main(argv: Sequence[str]) -> int:
    """Run the check and return the process exit code."""
    arguments = tuple(argv[1:])
    if len(arguments) not in (0, 1, 3) or (len(arguments) == 3 and arguments[1] != "--required"):
        print("usage: check_claude_settings.py [PROJECT_ROOT] | PROJECT_ROOT --required REQUIRED_JSON", file=sys.stderr)
        return 2
    project_root = Path(arguments[0]) if arguments else default_project_root()
    required = Path(arguments[2]) if len(arguments) == 3 else None
    try:
        report = check_settings(settings_paths(project_root, required))
    except SettingsError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(report.text, file=sys.stdout if report.passed else sys.stderr)
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
