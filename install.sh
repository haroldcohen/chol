#!/usr/bin/env bash
# Install chol from this clone: one symlink, BIN_DIR/chol -> src/bin/chol.
#   ./install.sh               install into ~/.local/bin (or $CHOL_BIN_DIR)
#   ./install.sh --uninstall   remove the symlink (only if it points to this clone)
# Never overwrites a file, or a symlink to another chol: remove it first.
set -euo pipefail

die() { echo "ERROR: $*" >&2; exit 1; }

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
TARGET="${ROOT}/src/bin/chol"
BIN_DIR="${CHOL_BIN_DIR:-${HOME}/.local/bin}"
LINK="${BIN_DIR}/chol"

case "${1:-}" in
  "")
    [[ -x "$TARGET" ]] || die "not executable: $TARGET"
    if [[ -L "$LINK" ]]; then
      [[ "$(readlink "$LINK")" == "$TARGET" ]] || die "$LINK points to $(readlink "$LINK"): remove it first."
      echo "Already installed: $LINK -> $TARGET"
    else
      [[ ! -e "$LINK" ]] || die "$LINK exists and is not a symlink: remove it first."
      mkdir -p "$BIN_DIR"
      ln -s "$TARGET" "$LINK"
      echo "Installed: $LINK -> $TARGET"
    fi
    case ":${PATH}:" in
      *":${BIN_DIR}:"*) ;;
      *) echo "WARNING: $BIN_DIR is not in PATH: add it to run 'chol'." >&2 ;;
    esac
    ;;
  --uninstall)
    if [[ -L "$LINK" && "$(readlink "$LINK")" == "$TARGET" ]]; then
      rm "$LINK"
      echo "Removed: $LINK"
    elif [[ -e "$LINK" || -L "$LINK" ]]; then
      die "$LINK is not a symlink to this clone: left as is."
    else
      echo "Not installed: $LINK"
    fi
    ;;
  *)
    die "usage: $0 [--uninstall]"
    ;;
esac
