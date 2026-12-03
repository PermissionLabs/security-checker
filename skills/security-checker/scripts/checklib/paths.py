"""Local state locations. Nothing here is ever written inside the repository
or inside a scanned project."""
from __future__ import annotations

import os
import sys

APP = "security-checker"


def default_state_dir() -> str:
    """SECURITY_CHECKER_STATE_DIR > XDG_STATE_HOME > platform default:
    macOS ~/Library/Application Support/security-checker,
    Windows %LOCALAPPDATA%/security-checker, others ~/.local/state/security-checker."""
    env = os.environ.get("SECURITY_CHECKER_STATE_DIR")
    if env:
        return os.path.expanduser(env)
    xdg = os.environ.get("XDG_STATE_HOME")
    if xdg:
        return os.path.join(os.path.expanduser(xdg), APP)
    home = os.path.expanduser("~")
    if sys.platform == "darwin":
        return os.path.join(home, "Library", "Application Support", APP)
    if sys.platform.startswith("win"):
        return os.path.join(os.environ.get("LOCALAPPDATA") or home, APP)
    return os.path.join(home, ".local", "state", APP)


def repo_root_of(path: str) -> str | None:
    """Nearest ancestor of `path` that contains a .git entry."""
    d = os.path.realpath(path)
    while True:
        if os.path.exists(os.path.join(d, ".git")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent


def is_inside(child: str, parent: str) -> bool:
    c, p = os.path.realpath(child), os.path.realpath(parent)
    return c == p or c.startswith(p.rstrip(os.sep) + os.sep)


def ensure_private_dir(path: str) -> str:
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path
