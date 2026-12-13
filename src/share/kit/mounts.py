"""Chol kit hook: replace project folders by sandbox-only folders (bind mounts).

Run as root by the kit's lifecycle hooks (install, and startup after a restart):
    python3 -I -c <this file> STORE PATH...
For each PATH (relative to the project, $WORKSPACE_DIR), STORE/PATH is created
(owned by agent) and bind-mounted over the project's PATH, created too if missing.
The host never sees what the sandbox writes there. Already mounted: left alone.
Every path is opened one name at a time without following symlinks, and the
mount goes through the opened folders, so a symlink planted in the project or in
STORE cannot redirect it. The sandbox base has no mount command: mount(2) is
called through ctypes. Standard library only, no Chol import: it runs in the sandbox.
"""

import ctypes
import os
import pwd
import sys

MS_BIND = 4096
DIRECTORY = os.O_PATH | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC


def open_folder(start: str, relative: str, owner: pwd.struct_passwd) -> int:
    """An O_PATH descriptor of start/relative, missing folders created for owner, no symlink followed."""
    fd = os.open(start, DIRECTORY)
    for name in relative.split("/"):
        try:
            child = os.open(name, DIRECTORY, dir_fd=fd)
        except FileNotFoundError:
            os.mkdir(name, 0o755, dir_fd=fd)
            os.chown(name, owner.pw_uid, owner.pw_gid, dir_fd=fd, follow_symlinks=False)
            child = os.open(name, DIRECTORY, dir_fd=fd)
        os.close(fd)
        fd = child
    return fd


def bind(source_fd: int, target_fd: int) -> None:
    """Bind-mount the folder of source_fd over the folder of target_fd."""
    libc = ctypes.CDLL(None, use_errno=True)
    source = f"/proc/self/fd/{source_fd}".encode()
    target = f"/proc/self/fd/{target_fd}".encode()
    if libc.mount(source, target, None, MS_BIND, None) != 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))


def main(store: str, paths: list[str]) -> int:
    workspace = os.environ.get("WORKSPACE_DIR", "")
    if not workspace.startswith("/") or workspace == "/":
        print(f"chol mounts: WORKSPACE_DIR must be the project folder, got {workspace!r}", file=sys.stderr)
        return 1
    agent = pwd.getpwnam("agent")
    failed = 0
    for path in paths:
        try:
            source = open_folder("/", store.lstrip("/") + "/" + path, agent)
            target = open_folder(workspace, path, agent)
            if os.fstat(source)[1:3] == os.fstat(target)[1:3]:
                print(f"chol mounts: {path} already mounted")
                continue
            bind(source, target)
            print(f"chol mounts: {workspace}/{path} -> {store}/{path} (sandbox only)")
        except OSError as error:
            print(f"chol mounts: {path} not mounted: {error}", file=sys.stderr)
            failed = 1
    return failed


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2:]))
