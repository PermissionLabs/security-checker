#!/usr/bin/env python3
"""Manage the saved project list (<state>/config.json) so every run checks
the same scope. Claude Code, Codex and Antigravity share the same state
folder, so they share this list.

  setup.py --discover [--root DIR ...] [--depth N] [--json]
  setup.py --add PATH [--add PATH ...] [--name NAME]
  setup.py --remove PATH|NAME [--remove ...]
  setup.py --add-root DIR [--depth N]      (re-scanned on every run)
  setup.py --remove-root DIR
  setup.py --list [--json]

--discover looks only at folder and file names (and file dates). It never
opens a file, never runs a process and never follows symlinks. Without
--root it scans these folders in your home folder, when they exist:
Developer, code, projects, src, work, repos, dev. Library, Documents,
Desktop and Downloads are scanned only when passed with --root.

Only this script writes config.json; never edit it by hand.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import date

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from checklib import config, lockfiles  # noqa: E402
from checklib.paths import default_state_dir, is_inside, repo_root_of  # noqa: E402

DEFAULT_ROOT_NAMES = ("Developer", "code", "projects", "src", "work", "repos", "dev")
NEVER_DEFAULT = ("Library", "Documents", "Desktop", "Downloads")  # only via an explicit --root
DEFAULT_DEPTH = 2


class SetupError(Exception):
    pass


# --------------------------------------------------------------------------
# Discovery (file names only)
# --------------------------------------------------------------------------
def default_roots(home: str) -> list[str]:
    """Existing default roots under `home`. Symlinked roots are skipped."""
    out, seen = [], set()
    for n in DEFAULT_ROOT_NAMES:
        if n in NEVER_DEFAULT:
            continue
        p = os.path.join(home, n)
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if os.path.islink(p) or not os.path.isdir(p) or (st.st_dev, st.st_ino) in seen:
            continue
        seen.add((st.st_dev, st.st_ino))
        out.append(p)
    return out


def describe(path: str) -> dict:
    """Ecosystems and last-modified date from directory entries and stat only."""
    try:
        names = os.listdir(path)
    except OSError:
        names = []
    manifests = lockfiles.manifest_names(names)
    mtimes = []
    for n in manifests:
        try:
            mtimes.append(os.stat(os.path.join(path, n), follow_symlinks=False).st_mtime)
        except OSError:
            continue
    return {"ecosystems": lockfiles.ecosystems_for(names), "manifests": manifests,
            "last_modified": date.fromtimestamp(max(mtimes)).isoformat() if mtimes else None}


def discover(roots, depth: int, state: str, saved_paths=()) -> list[dict]:
    """Projects below `roots` (shallow, no symlinks, skip node_modules/vendor/.venv/.git…)."""
    found, seen = [], set()
    for root in roots:
        for p in lockfiles.discover_projects(root, depth):
            p = os.path.abspath(p)
            if is_inside(p, state) or is_inside(state, p):
                continue
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if (st.st_dev, st.st_ino) in seen:
                continue
            seen.add((st.st_dev, st.st_ino))
            found.append(p)
    saved = {os.path.normcase(s) for s in saved_paths}
    out, used = [], {}
    for p in sorted(found):
        name = config.make_label(os.path.basename(p))
        used[name] = used.get(name, 0) + 1
        if used[name] > 1:
            name = f"{name}-{used[name]}"
        out.append({"name": name, "path": p, **describe(p),
                    "saved": os.path.normcase(config.normalize(p)) in saved})
    return out


# --------------------------------------------------------------------------
# Config edits
# --------------------------------------------------------------------------
def _display(path: str, home: str) -> str:
    h = home.rstrip(os.sep)
    if path == h:
        return "~"
    if path.startswith(h + os.sep):
        return "~" + path[len(h):]
    return path


def _target(path: str, state: str, home: str, kind: str) -> str:
    p = config.normalize(path)
    if not os.path.isdir(p):
        raise SetupError(f"not a folder: {_display(p, home)}")
    if is_inside(p, state):
        raise SetupError("the state folder, or a folder inside it, cannot be checked")
    if kind == "project" and is_inside(state, p):
        raise SetupError(f"{_display(p, home)} contains the state folder; choose a folder that does not")
    return p


def _unique_name(base: str, taken) -> str:
    if base not in taken:
        return base
    n = 2
    while f"{base[:60]}-{n}" in taken:
        n += 1
    return f"{base[:60]}-{n}"


def add_projects(doc, paths, name, state, home) -> list[str]:
    if name is not None and len(paths) != 1:
        raise SetupError("--name works with exactly one --add")
    if name is not None and not config.NAME_RE.match(name):
        raise SetupError("--name must be 1-64 characters: letters, digits, '.', '_' or '-', starting with a letter or digit")
    msgs = []
    for raw in paths:
        p = _target(raw, state, home, "project")
        existing = next((e for e in doc["projects"] if e["path"] == p), None)
        taken = {e["name"] for e in doc["projects"] if e is not existing}
        if existing:
            if name and name != existing["name"]:
                if name in taken:
                    raise SetupError(f"the name '{name}' is already used by another project")
                existing["name"] = name
                msgs.append(f"Renamed {_display(p, home)} to {name}.")
            else:
                msgs.append(f"Already in the list: {existing['name']} ({_display(p, home)}).")
            continue
        if name and name in taken:
            raise SetupError(f"the name '{name}' is already used by another project")
        n = name or _unique_name(config.make_label(os.path.basename(p)), taken)
        doc["projects"].append({"name": n, "path": p})
        msgs.append(f"Added {n} ({_display(p, home)}).")
    return msgs


def remove_projects(doc, keys, home) -> list[str]:
    msgs = []
    for k in keys:
        norm = config.normalize(k)
        hit = [e for e in doc["projects"] if e["name"] == k] or \
              [e for e in doc["projects"] if e["path"] in (norm, os.path.abspath(os.path.expanduser(k)))]
        if not hit:
            raise SetupError(f"not in the saved project list: {k}")
        for e in hit:
            doc["projects"].remove(e)
            msgs.append(f"Removed {e['name']} ({_display(e['path'], home)}).")
    return msgs


def add_roots(doc, paths, depth, state, home) -> list[str]:
    msgs = []
    for raw in paths:
        p = _target(raw, state, home, "root")
        existing = next((r for r in doc["scan_roots"] if r["path"] == p), None)
        if existing:
            existing["depth"] = depth
            msgs.append(f"Scan root {_display(p, home)} already saved; depth set to {depth}.")
        else:
            doc["scan_roots"].append({"path": p, "depth": depth})
            msgs.append(f"Added scan root {_display(p, home)} (depth {depth}, re-scanned on every run).")
    return msgs


def remove_roots(doc, paths, home) -> list[str]:
    msgs = []
    for raw in paths:
        cands = (config.normalize(raw), os.path.abspath(os.path.expanduser(raw)))
        hit = [r for r in doc["scan_roots"] if r["path"] in cands]
        if not hit:
            raise SetupError(f"not a saved scan root: {raw}")
        for r in hit:
            doc["scan_roots"].remove(r)
            msgs.append(f"Removed scan root {_display(r['path'], home)}.")
    return msgs


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------
def print_discovered(items, roots, home, out):
    where = ", ".join(_display(r, home) for r in roots) or "(no folders to scan)"
    if not items:
        print(f"No project folders found (shallow scan of {where}).", file=out)
        print("Add one directly with: setup.py --add <folder>", file=out)
        return
    print(f"Found {len(items)} project folder(s) (shallow scan of {where}; file names only):", file=out)
    print("", file=out)
    rows = [("#", "Name", "Path", "Ecosystems", "Last modified")]
    for i, it in enumerate(items, 1):
        rows.append((f"{i}{'*' if it['saved'] else ''}", it["name"], _display(it["path"], home),
                     ", ".join(it["ecosystems"]) or "-", it["last_modified"] or "-"))
    widths = [max(len(r[c]) for r in rows) for c in range(4)]
    for r in rows:
        print("  " + "  ".join(r[c].ljust(widths[c]) for c in range(4)) + "  " + r[4], file=out)
    print("", file=out)
    if any(it["saved"] for it in items):
        print("* already in the saved project list", file=out)
    print("To save: setup.py --add <path> [--add <path> ...]", file=out)


def print_list(doc, path, home, out):
    if doc is None:
        print("No project list saved yet. Run setup.py --discover, then setup.py --add <path>.", file=out)
        return
    print(f"Projects ({len(doc['projects'])}):", file=out)
    w = max((len(p["name"]) for p in doc["projects"]), default=0)
    for i, p in enumerate(doc["projects"], 1):
        flag = "" if os.path.isdir(p["path"]) else "  [missing: will show under Not checked]"
        print(f"  {i}. {p['name'].ljust(w)}  {_display(p['path'], home)}{flag}", file=out)
    print(f"Scan roots ({len(doc['scan_roots'])}):", file=out)
    for i, r in enumerate(doc["scan_roots"], 1):
        flag = "" if os.path.isdir(r["path"]) else "  [missing: will show under Not checked]"
        print(f"  {i}. {_display(r['path'], home)}  depth {r['depth']}{flag}", file=out)
    print(f"Saved in {_display(path, home)} (updated {doc['updated_at']}).", file=out)


def _list_json(doc):
    if doc is None:
        return {"saved": False, "projects": [], "scan_roots": []}
    return {"saved": True, "updated_at": doc["updated_at"],
            "projects": [{**p, "exists": os.path.isdir(p["path"])} for p in doc["projects"]],
            "scan_roots": [{**r, "exists": os.path.isdir(r["path"])} for r in doc["scan_roots"]]}


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def main(argv=None, home=None, out=None):
    out = out or sys.stdout
    home = os.path.abspath(home or os.path.expanduser("~"))
    p = argparse.ArgumentParser(description="Manage the saved security-checker project list")
    p.add_argument("--discover", action="store_true", help="list candidate project folders (file names only)")
    p.add_argument("--root", action="append", default=[], metavar="DIR", help="folder to scan with --discover")
    p.add_argument("--depth", type=int, default=DEFAULT_DEPTH, help="scan depth for --discover / --add-root")
    p.add_argument("--add", action="append", default=[], metavar="PATH", help="add a project folder")
    p.add_argument("--name", help="name for the single folder given with --add")
    p.add_argument("--remove", action="append", default=[], metavar="PATH|NAME", help="remove a project")
    p.add_argument("--add-root", action="append", default=[], metavar="DIR",
                   help="save a folder whose projects are found again on every run")
    p.add_argument("--remove-root", action="append", default=[], metavar="DIR", help="remove a saved scan root")
    p.add_argument("--list", action="store_true", help="show the saved project list")
    p.add_argument("--json", action="store_true", help="JSON output for --discover / --list")
    p.add_argument("--state-dir", default=None, help="local state folder (default: platform state dir)")
    a = p.parse_args(argv)

    edits = bool(a.add or a.remove or a.add_root or a.remove_root)
    modes = sum([a.discover, a.list, edits])
    try:
        if modes != 1:
            raise SetupError("choose one of --discover, --list, or edits (--add/--remove/--add-root/--remove-root)")
        if a.name is not None and not a.add:
            raise SetupError("--name needs --add")
        if a.root and not a.discover:
            raise SetupError("--root works with --discover; to save a folder that is re-scanned, use --add-root")
        if not 0 <= a.depth <= config.MAX_DEPTH:
            raise SetupError(f"--depth must be between 0 and {config.MAX_DEPTH}")
        state = config.normalize(a.state_dir or default_state_dir())
        repo = repo_root_of(HERE)
        if repo and is_inside(state, repo):
            raise SetupError("the state folder is inside this repo; use a path outside it")
        doc = config.load(state)

        if a.discover:
            if a.root:
                roots = []
                for r in a.root:
                    rp = config.normalize(r)
                    if not os.path.isdir(rp):
                        raise SetupError(f"not a folder: {_display(rp, home)}")
                    roots.append(rp)
            else:
                roots = default_roots(home)
            items = discover(roots, a.depth, state, [x["path"] for x in (doc or {}).get("projects", [])])
            if a.json:
                print(json.dumps({"roots": roots, "depth": a.depth, "projects": items}, ensure_ascii=False, indent=1),
                      file=out)
            else:
                print_discovered(items, roots, home, out)
            return 0

        if a.list:
            if a.json:
                print(json.dumps(_list_json(doc), ensure_ascii=False, indent=1), file=out)
            else:
                print_list(doc, config.config_path(state), home, out)
            return 0

        doc = doc or config.empty()
        msgs = []
        msgs += remove_projects(doc, a.remove, home)
        msgs += remove_roots(doc, a.remove_root, home)
        msgs += add_projects(doc, a.add, a.name, state, home)
        msgs += add_roots(doc, a.add_root, a.depth, state, home)
        path = config.save(state, doc)
    except (SetupError, config.ConfigError, OSError) as e:
        print(f"setup: {e}", file=sys.stderr)
        return 2
    for m in msgs:
        print(m, file=out)
    print("", file=out)
    print_list(config.load(state), path, home, out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
