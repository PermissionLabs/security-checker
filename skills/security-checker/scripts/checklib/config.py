"""The saved, per-machine project list: <state>/config.json.

Written only by scripts/setup.py (atomic replace, mode 0600). Read by
local_check.py when no --project / --scan-root is given, so every run
checks the same scope. Claude Code, Codex and Antigravity share the same
state folder and therefore the same list.

  {"schema_version": 1,
   "projects":   [{"name": "web", "path": "/abs/path"}],
   "scan_roots": [{"path": "/abs/path", "depth": 2}],
   "updated_at": "YYYY-MM-DDTHH:MM:SSZ"}
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone

from .jsonschema_lite import validate
from .paths import ensure_private_dir

CONFIG_NAME = "config.json"
SCHEMA_VERSION = 1
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MAX_DEPTH = 5
SCHEMA_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                           "schema", "config.schema.json")


class ConfigError(Exception):
    pass


def config_path(state: str) -> str:
    return os.path.join(state, CONFIG_NAME)


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def empty() -> dict:
    return {"schema_version": SCHEMA_VERSION, "projects": [], "scan_roots": [], "updated_at": now_utc()}


def make_label(s: str) -> str:
    """A report-safe project name from a folder name (never a full path)."""
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", s).strip("-.") or "project"
    return s[:64] if NAME_RE.match(s[:64]) else "project"


def normalize(path: str) -> str:
    """Absolute, user-expanded, symlink-resolved path."""
    return os.path.realpath(os.path.abspath(os.path.expanduser(path)))


def check(doc) -> dict:
    """Schema plus the rules a schema cannot express. Raises ConfigError."""
    with open(SCHEMA_PATH, encoding="utf-8") as f:
        schema = json.load(f)
    errs = validate(doc, schema)
    if errs:
        raise ConfigError("config.json is invalid: " + "; ".join(errs[:5]))
    names, paths, roots = set(), set(), set()
    for p in doc["projects"]:
        if not os.path.isabs(p["path"]):
            raise ConfigError("config.json is invalid: project paths must be absolute")
        if p["name"] in names or p["path"] in paths:
            raise ConfigError("config.json is invalid: duplicate project name or path")
        names.add(p["name"])
        paths.add(p["path"])
    for r in doc["scan_roots"]:
        if not os.path.isabs(r["path"]):
            raise ConfigError("config.json is invalid: scan root paths must be absolute")
        if r["path"] in roots:
            raise ConfigError("config.json is invalid: duplicate scan root")
        roots.add(r["path"])
    return doc


def load(state: str) -> dict | None:
    """Return the validated config, or None when no list has been saved."""
    path = config_path(state)
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        raise ConfigError(f"config.json could not be read ({type(e).__name__})") from None
    return check(doc)


def save(state: str, doc: dict) -> str:
    """Validate, sort deterministically and write atomically (0600)."""
    doc = dict(doc)
    doc["projects"] = sorted(doc["projects"], key=lambda p: (p["name"], p["path"]))
    doc["scan_roots"] = sorted(doc["scan_roots"], key=lambda r: r["path"])
    doc["updated_at"] = now_utc()
    check(doc)
    ensure_private_dir(state)
    path = config_path(state)
    tmp = f"{path}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(doc, ensure_ascii=False, indent=1, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return path
