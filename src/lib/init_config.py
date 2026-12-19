"""Write a new chol.toml for chol init: render the template, then create the file.

    python3 -I lib/init_config.py render FOLDER_NAME ORIGIN_URL TEMPLATE NETWORKS_DIR
    python3 -I lib/init_config.py write SOURCE TARGET

render prints the config: the template (share/init.toml) with the project name
made from FOLDER_NAME, the [project.vcs] table (github with ORIGIN_URL when it is a
GitHub repository URL, else "none"; ORIGIN_URL may be empty), and every key of the
[smart.networks] register denied. Values are written only once they match strict
patterns, so nothing in a folder name or a remote URL can change the TOML.

write creates TARGET with SOURCE's content, never replacing anything: O_CREAT | O_EXCL
fails on any existing entry, a symlink included (even a dangling one).

Requires Python 3.11+. Standard library only.
"""

from __future__ import annotations

import os
import re
import sys
import tomllib
from pathlib import Path

PROJECT_NAME = re.compile(r"[a-z0-9][a-z0-9._-]*")
DEFAULT_NAME = "my-project"
MAX_NAME_LENGTH = 63
GITHUB_REPOSITORY = (
    re.compile(r"git@github\.com:(?P<slug>[A-Za-z0-9-]+/[A-Za-z0-9._-]+?)(\.git)?"),
    re.compile(r"ssh://git@github\.com/(?P<slug>[A-Za-z0-9-]+/[A-Za-z0-9._-]+?)(\.git)?/?"),
    re.compile(r"https://github\.com/(?P<slug>[A-Za-z0-9-]+/[A-Za-z0-9._-]+?)(\.git)?/?"),
)
NETWORK_KEY = re.compile(r"[a-z0-9][a-z0-9-]*")
VCS_MARKER = "# @INIT:VCS@"
NETWORKS_MARKER = "# @INIT:NETWORKS@"

VCS_GITHUB = """\
# Version control: git fetch and push on this repository only, with a token
# scoped to it (chol create asks for it).
[project.vcs]
provider = "github"
url = "git@github.com:{slug}.git"
"""

VCS_NONE = """\
# Version control: none (no GitHub remote found). For GitHub, replace with:
#   provider = "github"
#   url = "git@github.com:owner/repo.git"
[project.vcs]
provider = "none"
"""


def project_name(folder: str) -> str:
    """The folder name as a valid sandbox name: lowercase, other characters as '-'."""
    name = re.sub(r"[^a-z0-9._-]+", "-", folder.lower()).lstrip("._-")[:MAX_NAME_LENGTH].rstrip("._-")
    return name if PROJECT_NAME.fullmatch(name) else DEFAULT_NAME


def github_slug(url: str) -> str | None:
    matches = (pattern.fullmatch(url.strip()) for pattern in GITHUB_REPOSITORY)
    return next((match["slug"] for match in matches if match), None)


def vcs_table(origin: str) -> str:
    slug = github_slug(origin)
    return VCS_GITHUB.format(slug=slug) if slug else VCS_NONE


def comment(text: str) -> str:
    """A register description as a one-line comment: printable characters only."""
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())


def network_lines(register: Path) -> str:
    """One `key = "deny"` line per register file, with its description."""
    lines = []
    for path in sorted(register.glob("*.toml")):
        key = path.stem
        if not NETWORK_KEY.fullmatch(key):
            continue
        with path.open("rb") as file:
            entry = tomllib.load(file).get("networks", {}).get(key, {})
        description = comment(str(entry.get("description", "")))
        lines.append(f'{key} = "deny"' + (f"  # {description}" if description else ""))
    return "\n".join(lines)


def render(folder: str, origin: str, template: Path, register: Path) -> str:
    text = template.read_text(encoding="utf-8")
    for marker in (VCS_MARKER, NETWORKS_MARKER):
        if text.count(marker) != 1:
            raise ValueError(f"{template}: marker {marker!r} must appear once")
    return (
        text.replace("__PROJECT__", project_name(folder))
        .replace(VCS_MARKER + "\n", vcs_table(origin))
        .replace(NETWORKS_MARKER, network_lines(register))
    )


def write(source: Path, target: Path) -> None:
    data = source.read_bytes()
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "wb") as file:
        file.write(data)


def main(argv: list[str]) -> int:
    try:
        match argv:
            case ["render", folder, origin, template, register]:
                sys.stdout.write(render(folder, origin, Path(template), Path(register)))
            case ["write", source, target]:
                write(Path(source), Path(target))
            case _:
                print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
                return 1
    except FileExistsError:
        print(f"ERROR: {argv[2]} already exists: chol init never replaces a file.", file=sys.stderr)
        return 1
    except (OSError, ValueError, tomllib.TOMLDecodeError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
