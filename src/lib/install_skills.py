"""Plan and apply the [smart.agents.skills] of a chol config: the project's .claude/skills/.

Host only (chol plan, chol apply, chol create). Each skill is a folder of a GitHub
repository: the archive of a commit is downloaded from codeload.github.com, checked,
and compared with .claude/skills/<name>/. Nothing runs inside the sandbox, so it needs
no network rule.

    python3 -I lib/install_skills.py plan PROJECT_ROOT SKILLS_FILE PLAN_FILE
    python3 -I lib/install_skills.py apply PROJECT_ROOT PLAN_FILE

SKILLS_FILE holds `render_config.py query skills` (name|owner/repo|path|commit entries,
NUL-terminated; empty path = the repository root, empty commit = the latest commit of
the default branch).

plan prints, for each skill, whether its folder matches the commit's files, is missing
(+) or differs (~, with the files added, removed or changed), and writes the skills to
install to PLAN_FILE (name|owner/repo|path|commit|pinned, the commit resolved; "latest"
instead of "pinned" when the config gives no commit: chol apply and create warn first). Exit code 0 in
sync, 2 differences, 1 error. apply installs PLAN_FILE's skills at exactly those
commits: what plan showed, even if a branch moved in between. Skills removed from the
config are left in place.

The project folder is writable from the sandbox, so the agent could plant symlinks
in it: .claude, .claude/skills and the skill folders are opened one name at a time
without following symlinks, and every write goes through those folder descriptors.
The archive is checked too: it must be the commit asked for (GitHub's pax comment),
and the skill folder must hold only regular files and folders, SKILL.md at its root.

Requires Python 3.11+. Standard library only.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import stat
import sys
import tarfile
import urllib.error
import urllib.request
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

SKILL_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
SKILL_REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}")
SKILL_PATH = re.compile(r"[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*")
GIT_COMMIT = re.compile(r"[0-9a-f]{40}")
LATEST = "HEAD"
# Plan file: each entry ends with how its commit was chosen (the config's, or the latest)
PINNED, UNPINNED = "pinned", "latest"
ARCHIVE_HOST = "codeload.github.com"
ARCHIVE_URL = "https://" + ARCHIVE_HOST + "/{repo}/tar.gz/{commit}"
SKILLS_FOLDER = (".claude", "skills")
SKILL_FILE = "SKILL.md"
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_SKILL_BYTES = 16 * 1024 * 1024
MAX_SKILL_FILES = 2000
TIMEOUT_SECONDS = 60
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
NEW_FILE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC

# Relative path inside the skill -> (content, executable)
Files = Mapping[str, tuple[bytes, bool]]


class SkillError(Exception):
    """A skill cannot be planned or installed."""


@dataclass(frozen=True)
class Skill:
    """A skill: a folder of a GitHub repository ("" = the root) at a commit ("" = the latest)."""

    name: str
    repo: str
    path: str
    commit: str

    def label(self, commit: str = "") -> str:
        """repo@short-commit and the folder, for messages."""
        at = (commit or self.commit)[:12] or "latest"
        return f"{self.repo}@{at}{' ' + self.path if self.path else ''}"


# --- Entries (pure) ------------------------------------------------------------


def clean_segments(path: str) -> bool:
    """No empty, . or .. segment."""
    return all(part not in ("", ".", "..") for part in path.split("/"))


def parse_entry(entry: str, commit_required: bool) -> Skill:
    """A "name|owner/repo|path|commit" entry, checked again (it comes from a file)."""
    fields = entry.split("|")
    if len(fields) != 4:
        raise SkillError(f"invalid skills entry {entry!r}")
    name, repo, path, commit = fields
    valid = (
        SKILL_NAME.fullmatch(name)
        and SKILL_REPO.fullmatch(repo)
        and clean_segments(repo)
        and (path == "" or (SKILL_PATH.fullmatch(path) and clean_segments(path)))
        and (GIT_COMMIT.fullmatch(commit) or (commit == "" and not commit_required))
    )
    if not valid:
        raise SkillError(f"invalid skills entry {entry!r}")
    return Skill(name, repo, path, commit)


def plan_entry(skill: Skill, pinned: bool) -> str:
    """A plan file entry: "name|owner/repo|path|commit|pinned" (or "|latest": no commit in the config)."""
    return f"{skill.name}|{skill.repo}|{skill.path}|{skill.commit}|{PINNED if pinned else UNPINNED}"


def parse_plan_entry(entry: str) -> Skill:
    """A plan file entry, checked again: its commit must be resolved."""
    head, _, origin = entry.rpartition("|")
    if origin not in (PINNED, UNPINNED):
        raise SkillError(f"invalid plan entry {entry!r}")
    return parse_entry(head, commit_required=True)


def differences(installed: Files, wanted: Files) -> tuple[str, ...]:
    """The files that differ: "+ added", "- removed", "~ changed"."""
    return (
        *(f"    + {path}" for path in sorted(wanted.keys() - installed.keys())),
        *(f"    - {path}" for path in sorted(installed.keys() - wanted.keys())),
        *(f"    ~ {path}" for path in sorted(wanted.keys() & installed.keys()) if wanted[path] != installed[path]),
    )


# --- Archive (pure) -------------------------------------------------------------


def member_parts(name: str) -> tuple[str, ...]:
    """The segments of an archive member name, or a SkillError if unsafe."""
    parts = tuple(part for part in name.split("/") if part != "")
    if name.startswith("/") or not parts or any(part in (".", "..") for part in parts):
        raise SkillError(f"unsafe path in the archive: {name!r}")
    if any(ord(char) < 32 or char in "\x7f\\" for char in name):
        raise SkillError(f"unsafe path in the archive: {name!r}")
    return parts


def skill_files(archive: bytes, skill: Skill, commit: str) -> tuple[str, dict[str, tuple[bytes, bool]]]:
    """The commit and the files of the skill's folder in a GitHub archive of commit
    (LATEST: the default branch's latest commit, read from the archive)."""
    try:
        tar = tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz")
    except (tarfile.TarError, OSError, EOFError) as error:
        raise SkillError(f"{skill.name}: not a valid archive ({error})") from error
    with tar:
        archive_commit = tar.pax_headers.get("comment", "")
        if not GIT_COMMIT.fullmatch(archive_commit) or commit not in (LATEST, archive_commit):
            raise SkillError(f"{skill.name}: the archive is not commit {commit} of {skill.repo}")
        members = tar.getmembers()
        tops = {member_parts(member.name)[0] for member in members}
        if len(tops) != 1:
            raise SkillError(f"{skill.name}: unexpected archive layout")
        prefix = (*tops, *(skill.path.split("/") if skill.path else ()))
        files: dict[str, tuple[bytes, bool]] = {}
        total = 0
        for member in members:
            parts = member_parts(member.name)
            if parts[: len(prefix)] != prefix or len(parts) == len(prefix) or member.isdir():
                continue
            relative = "/".join(parts[len(prefix) :])
            if not member.isreg():
                raise SkillError(f"{skill.name}: {relative} is not a regular file (links are refused)")
            total += member.size
            if total > MAX_SKILL_BYTES or len(files) >= MAX_SKILL_FILES:
                raise SkillError(f"{skill.name}: the skill folder is too large")
            content = tar.extractfile(member)
            if content is None:
                raise SkillError(f"{skill.name}: cannot read {relative}")
            files[relative] = (content.read(), bool(member.mode & 0o111))
    if SKILL_FILE not in files:
        where = skill.path or "the repository root"
        raise SkillError(f"{skill.name}: no {SKILL_FILE} in {where} of {skill.label(archive_commit)}")
    return archive_commit, files


def download(skill: Skill, commit: str) -> bytes:
    """The archive of the skill's repository at commit (HTTPS, codeload.github.com only)."""
    url = ARCHIVE_URL.format(repo=skill.repo, commit=commit)
    what = f"{skill.name}: cannot download {skill.repo}@{commit}"
    try:
        with urllib.request.urlopen(url, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310 (fixed https host)
            if urlsplit(response.geturl()).hostname != ARCHIVE_HOST:
                raise SkillError(f"{skill.name}: redirected away from {ARCHIVE_HOST}")
            data = response.read(MAX_ARCHIVE_BYTES + 1)
    except urllib.error.HTTPError as error:
        hint = " (unknown repository or commit, or a private repository)" if error.code == 404 else ""
        raise SkillError(f"{what}: HTTP {error.code}{hint}") from error
    except (urllib.error.URLError, OSError) as error:
        raise SkillError(f"{what}: {error}") from error
    if len(data) > MAX_ARCHIVE_BYTES:
        raise SkillError(f"{skill.name}: the archive of {skill.repo} is too large")
    return data


def fetch(skill: Skill) -> tuple[str, dict[str, tuple[bytes, bool]]]:
    """The resolved commit and the files of a skill, downloaded and checked."""
    commit = skill.commit or LATEST
    return skill_files(download(skill, commit), skill, commit)


# --- Project folder (no symlink followed) --------------------------------------------


def open_folder(parent: int, name: str, create: bool) -> int:
    """A descriptor of the folder name in parent, never through a symlink."""
    if create:
        try:
            os.mkdir(name, 0o755, dir_fd=parent)
        except FileExistsError:
            pass
    try:
        return os.open(name, DIRECTORY_FLAGS, dir_fd=parent)
    except OSError as error:
        raise SkillError(f"{name}: not a plain folder (a symlink?): {error.strerror}") from error


def open_project(project_root: str) -> int:
    """A descriptor of the project folder."""
    return os.open(project_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)


def skills_folder(root_fd: int, create: bool) -> int | None:
    """A descriptor of <project>/.claude/skills (None if missing and not create)."""
    fd = os.dup(root_fd)
    try:
        for name in SKILLS_FOLDER:
            if not create and not exists(fd, name):
                os.close(fd)
                return None
            child = open_folder(fd, name, create=create)
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    return fd


def exists(parent: int, name: str) -> bool:
    """Whether parent holds an entry name (a symlink included)."""
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def read_folder(fd: int, prefix: str = "") -> Iterator[tuple[str, tuple[bytes, bool]]]:
    """Every file below a folder, regular files and folders only (anything else is refused)."""
    with os.scandir(fd) as entries:
        names = sorted((entry.name, entry) for entry in entries)
    for name, entry in names:
        relative = f"{prefix}{name}"
        if entry.is_dir(follow_symlinks=False):
            child = open_folder(fd, name, create=False)
            try:
                yield from read_folder(child, relative + "/")
            finally:
                os.close(child)
        elif entry.is_file(follow_symlinks=False):
            file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            with os.fdopen(file_fd, "rb") as handle:
                mode = os.fstat(handle.fileno()).st_mode
                yield relative, (handle.read(), bool(mode & 0o111))
        else:
            raise SkillError(f"{relative}: not a regular file or folder")


def installed_files(skills_fd: int | None, name: str) -> dict[str, tuple[bytes, bool]] | None:
    """The files of an installed skill, or None if it is not there."""
    if skills_fd is None or not exists(skills_fd, name):
        return None
    if not stat.S_ISDIR(os.stat(name, dir_fd=skills_fd, follow_symlinks=False).st_mode):
        raise SkillError(f".claude/skills/{name} is not a folder (a symlink?)")
    fd = open_folder(skills_fd, name, create=False)
    try:
        return dict(read_folder(fd))
    finally:
        os.close(fd)


def write_files(fd: int, files: Files) -> None:
    """Write files below the folder fd, making subfolders as needed."""
    for relative, (content, executable) in sorted(files.items()):
        *folders, file_name = relative.split("/")
        current = os.dup(fd)
        try:
            for folder in folders:
                child = open_folder(current, folder, create=True)
                os.close(current)
                current = child
            file_fd = os.open(file_name, NEW_FILE_FLAGS, 0o755 if executable else 0o644, dir_fd=current)
            with os.fdopen(file_fd, "wb") as handle:
                handle.write(content)
        finally:
            os.close(current)


def remove(parent: int, name: str) -> None:
    """Remove an entry of a folder (shutil.rmtree with dir_fd never follows symlinks)."""
    if not exists(parent, name):
        return
    if stat.S_ISDIR(os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode):
        shutil.rmtree(name, dir_fd=parent)
    else:
        os.unlink(name, dir_fd=parent)


def install(skills_fd: int, name: str, files: Files) -> None:
    """Write the skill to a temporary folder, then move it in place (the old one removed)."""
    new, old = f".{name}.chol-new", f".{name}.chol-old"
    remove(skills_fd, new)
    remove(skills_fd, old)
    fd = open_folder(skills_fd, new, create=True)
    try:
        write_files(fd, files)
    finally:
        os.close(fd)
    if exists(skills_fd, name):
        if not stat.S_ISDIR(os.stat(name, dir_fd=skills_fd, follow_symlinks=False).st_mode):
            raise SkillError(f".claude/skills/{name} is not a folder (a symlink?)")
        os.rename(name, old, src_dir_fd=skills_fd, dst_dir_fd=skills_fd)
    os.rename(new, name, src_dir_fd=skills_fd, dst_dir_fd=skills_fd)
    remove(skills_fd, old)


# --- Commands ----------------------------------------------------------------------


def read_entries(path: str) -> tuple[str, ...]:
    """The entries of a NUL-separated file."""
    with open(path, "rb") as handle:
        raw = handle.read().decode("utf-8")
    return tuple(entry for entry in raw.split("\0") if entry)


def plan_skill(skills_fd: int | None, skill: Skill) -> tuple[Skill | None, tuple[str, ...]]:
    """The skill to install (its commit resolved, None if in sync) and the lines describing it.
    A skill without a commit in the config is marked "(latest, not pinned)"."""
    commit, wanted = fetch(skill)
    resolved = Skill(skill.name, skill.repo, skill.path, commit)
    installed = installed_files(skills_fd, skill.name)
    where = f".claude/skills/{skill.name}"
    if installed == wanted:
        return None, ()
    unpinned = "" if skill.commit else " (latest, not pinned)"
    if installed is None:
        return resolved, (f"+ skill {skill.name}: {resolved.label()}{unpinned} -> {where}",)
    return resolved, (
        f"~ skill {skill.name}: {where} differs from {resolved.label()}{unpinned}",
        *differences(installed, wanted),
    )


def plan_command(project_root: str, skills_file: str, plan_file: str) -> int:
    """`plan`: print the skills to install or update, write them to plan_file."""
    skills = tuple(parse_entry(entry, commit_required=False) for entry in read_entries(skills_file))
    root_fd = open_project(project_root)
    try:
        skills_fd = skills_folder(root_fd, create=False)
        try:
            planned = tuple(plan_skill(skills_fd, skill) for skill in skills)
        finally:
            if skills_fd is not None:
                os.close(skills_fd)
    finally:
        os.close(root_fd)
    changes = tuple((resolved, bool(skill.commit)) for skill, (resolved, _) in zip(skills, planned) if resolved)
    with open(plan_file, "wb") as handle:
        handle.write(b"".join(plan_entry(skill, pinned).encode() + b"\0" for skill, pinned in changes))
    for _, lines in planned:
        if lines:
            print("\n".join(lines))
    if not skills:
        print("Skills: none in the config.")
    elif changes:
        print(f"Skills: {len(changes)} to install or update, {len(skills) - len(changes)} in sync (.claude/skills/).")
    else:
        print(f"Skills in sync: {len(skills)} skill(s) match the config (.claude/skills/).")
    return 2 if changes else 0


def apply_command(project_root: str, plan_file: str) -> int:
    """`apply`: install the planned skills at their resolved commits."""
    skills = tuple(map(parse_plan_entry, read_entries(plan_file)))
    if not skills:
        return 0
    # Every skill is downloaded and checked before the project is touched.
    fetched = tuple((skill, fetch(skill)[1]) for skill in skills)
    root_fd = open_project(project_root)
    try:
        skills_fd = skills_folder(root_fd, create=True)
        assert skills_fd is not None
        try:
            for skill, files in fetched:
                install(skills_fd, skill.name, files)
                print(f"  skill {skill.name}: {skill.label()} -> .claude/skills/{skill.name}")
        finally:
            os.close(skills_fd)
    finally:
        os.close(root_fd)
    print(f"Applied: {len(skills)} skill(s) installed. Review them (git diff) and commit them.")
    return 0


USAGE = "usage: install_skills.py plan PROJECT_ROOT SKILLS_FILE PLAN_FILE | apply PROJECT_ROOT PLAN_FILE"


def main(argv: Sequence[str]) -> int:
    """Dispatch the command and return the exit code."""
    command, *arguments = argv[1:] or ("",)
    try:
        if command == "plan" and len(arguments) == 3:
            return plan_command(*arguments)
        if command == "apply" and len(arguments) == 2:
            return apply_command(*arguments)
    except (SkillError, OSError, UnicodeDecodeError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(USAGE, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
