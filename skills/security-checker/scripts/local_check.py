#!/usr/bin/env python3
"""Check this machine and chosen project folders against VERIFIED advisories
(accumulated locally, default 90 days) and the runtime EOL table. Read-only:
it never installs, upgrades or removes anything and writes only to a local
state directory outside the repository and outside scanned projects.

Two scopes
  machine  OS, runtimes/toolchains, global packages, crypto libraries,
           browsers. Processes come only from templates.INVENTORY_COMMANDS
           (fixed argv, no parameters, shell=False, timeout, empty cwd).
  project  lockfiles / manifests / runtime pins, parsed as files only. No
           package manager or build tool is ever run in a project.

Project scope: --project / --scan-root for this run, otherwise the saved
list in <state>/config.json (managed by setup.py). Saved folders that are
missing are reported under "Not checked". --no-config ignores the list.

Outputs per run (<state>/runs/<date>/<time>/):
  report.json    machine-readable, schema/report.schema.json
  report.md      rendered only from report.json, fixed section order
  snapshot.json  local data for explaining changes on the next run

Network: none, unless --online-osv is given (package name + version only,
to api.osv.dev; see checklib/osv_online.py).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import date, datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from checklib import config as configlib  # noqa: E402
from checklib import feedcache, history, lockfiles, machine, osv_online  # noqa: E402
from checklib import report as reportlib  # noqa: E402
from checklib.evaluate import (RUNTIME_PRODUCTS, Acc, evaluate_config, evaluate_runtimes, finalize,  # noqa: E402
                               load_crypto, match_kev_products, match_packages, match_vendor,
                               template_consistent)
from checklib.history import inv_key  # noqa: E402
from checklib.jsonschema_lite import validate  # noqa: E402
from checklib.machine import run_inventory  # noqa: E402,F401  (re-exported for tests)
from checklib.paths import default_state_dir, ensure_private_dir, is_inside, repo_root_of  # noqa: E402

TOOL_VERSION = "0.2.0"
SKILL_DIR = os.path.dirname(HERE)
SCHEMA_PATH = os.path.join(SKILL_DIR, "schema", "feed.schema.json")
REPORT_SCHEMA_PATH = os.path.join(SKILL_DIR, "schema", "report.schema.json")
LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class InputError(Exception):
    pass


# --------------------------------------------------------------------------
# Input documents
# --------------------------------------------------------------------------
def verify_record(path):
    """advisories.json must sit next to a verification.json whose sha256 matches."""
    d = os.path.dirname(os.path.abspath(path))
    rec_path = os.path.join(d, "verification.json")
    if not os.path.isfile(rec_path):
        raise InputError("verification.json missing: verify with fetch_verify.py first")
    with open(rec_path) as f:
        rec = json.load(f)
    with open(path, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    if rec.get("sha256") != digest:
        raise InputError("advisories.json changed after verification")
    return rec


def load_schema():
    with open(SCHEMA_PATH, encoding="utf-8") as f:
        return json.load(f)


def check_doc(doc, schema):
    target = schema["$defs"]["advisories"] if doc.get("kind") == "advisories" else schema
    errs = validate(doc, target, root=schema)
    if errs:
        raise InputError("schema validation failed: " + "; ".join(errs[:5]))
    return doc


def load_doc(path, schema):
    with open(path, encoding="utf-8") as f:
        return check_doc(json.load(f), schema)


# --------------------------------------------------------------------------
# Projects
# --------------------------------------------------------------------------
def _label(s):
    return configlib.make_label(s)


def _root_entries(root, depth):
    out = []
    for p in lockfiles.discover_projects(root, depth):
        rel = os.path.relpath(p, root)
        lab = _label(os.path.basename(root)) if rel == "." else "/".join(_label(x) for x in rel.split(os.sep))
        out.append((lab, p))
    return out


def _dedupe(entries):
    seen_paths, out, used = set(), [], {}
    for lab, path in sorted(entries, key=lambda e: (e[0], e[1])):
        if path in seen_paths:
            continue
        seen_paths.add(path)
        n = used.get(lab, 0) + 1
        used[lab] = n
        out.append((lab if n == 1 else f"{lab}~{n}", path))
    return out


def resolve_projects(project_args=(), scan_root=None, scan_depth=2):
    """Return sorted [(label, realpath)]. Labels are user-given names, paths
    relative to --scan-root, or folder names; never absolute paths."""
    entries = []
    for arg in project_args:
        name, path = None, arg
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]{0,63})=(.+)$", arg)
        if m and not os.path.isdir(arg):
            name, path = m.group(1), m.group(2)
        path = os.path.realpath(os.path.expanduser(path))
        if not os.path.isdir(path):
            raise InputError(f"not a project folder: {name or os.path.basename(path)}")
        entries.append((name or _label(os.path.basename(path)), path))
    if scan_root:
        root = os.path.realpath(os.path.expanduser(scan_root))
        if not os.path.isdir(root):
            raise InputError("--scan-root is not a folder")
        entries += _root_entries(root, scan_depth)
    return _dedupe(entries)


NO_CONFIG_REASON = "no project list saved; run setup.py"


def resolve_config(cfg, state):
    """Projects from the saved list: (projects, unchecked). A configured folder
    that is missing (or unusable) is reported under Not checked, never
    silently dropped. Saved projects keep their names; folders found below a
    scan root are named by their path relative to that root."""
    unchecked = []
    if cfg is None:
        return [], [{"scope": "project", "project": None, "what": "projects", "reason": NO_CONFIG_REASON}]
    named, found = [], []
    for p in cfg["projects"]:
        path = os.path.realpath(p["path"])
        if not os.path.isdir(path):
            unchecked.append({"scope": "project", "project": p["name"], "what": "(project)",
                              "reason": "configured folder not found"})
        elif is_inside(state, path) or is_inside(path, state):
            unchecked.append({"scope": "project", "project": p["name"], "what": "(project)",
                              "reason": "skipped: overlaps the state folder"})
        else:
            named.append((p["name"], path))
    for r in cfg["scan_roots"]:
        root = os.path.realpath(r["path"])
        what = "scan root " + _label(os.path.basename(root))
        if not os.path.isdir(root):
            unchecked.append({"scope": "project", "project": None, "what": what,
                              "reason": "configured scan root not found"})
            continue
        for lab, path in _root_entries(root, r["depth"]):
            if is_inside(state, path) or is_inside(path, state):
                continue
            found.append((lab, path))
    named_paths = {p for _, p in named}
    projects = _dedupe(named + [e for e in found if e[1] not in named_paths])
    return projects, unchecked


# --------------------------------------------------------------------------
# Core
# --------------------------------------------------------------------------
def check(docs, *, machine_scope=True, projects=(), today=None, now=None, prev_snapshot=None, prev_run=None,
          runner=None, allow_commands=True, online_osv=False, osv_http=None, verification="verified",
          cache_days=feedcache.DEFAULT_DAYS, extra_unchecked=(), machine_inventory=None, project_source="flags"):
    """Return (report, markdown, snapshot, osv_payload)."""
    today = today or date.today()
    now = now or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    items, reference, runtimes, feeds = feedcache.merge(docs)
    quarantined, usable = [], []
    for it in items:
        if not template_consistent(it):
            quarantined.append(it["id"])
        elif it.get("status") != "withdrawn":
            usable.append(it)
    unchecked = [dict(u) for u in extra_unchecked]

    pkg_sets, rt_records, action_sets, inv_index = [], [], [], {}

    def index(scope, project, eco, name, ver):
        inv_index.setdefault(inv_key(scope, project, eco, name), set()).add(ver or "?")

    if machine_scope:
        m = machine_inventory if machine_inventory is not None else \
            machine.collect_machine(runner=runner, allow_commands=allow_commands)
        pkg_sets.append(("machine", None, m["packages"]))
        for r in m["runtimes"]:
            rt_records.append(("machine", None, r))
        for u in m["unchecked"]:
            unchecked.append({"scope": "machine", "project": None, **u})
    for label, path in projects:
        res = lockfiles.scan_project(path)
        for p in res["packages"]:
            p["_path"] = path  # used only for the local package.json diff; never written out
        pkg_sets.append(("project", label, res["packages"]))
        for r in res["runtimes"]:
            rt_records.append(("project", label, r))
        action_sets.append((label, res["actions"]))
        for u in res["unchecked"]:
            unchecked.append({"scope": "project", "project": label, **u})
        if not res["packages"] and not res["runtimes"] and not res["actions"]:
            unchecked.append({"scope": "project", "project": label, "what": "(project)",
                              "reason": "no supported lockfile or manifest found"})
    for scope, project, pkgs in pkg_sets:
        for p in pkgs:
            index(scope, project, p["ecosystem"], p["name"], p.get("version"))
    for scope, project, r in rt_records:
        eco = RUNTIME_PRODUCTS.get(r["runtime"], (None, "runtime"))[1]
        index(scope, project, eco, r["runtime"], r["version"])

    osv_meta = {"enabled": bool(online_osv), "packages_sent": 0, "endpoint": None, "error": None}
    osv_payload = None
    eval_items = list(usable)
    if online_osv:
        all_pkgs = [p for _, _, pkgs in pkg_sets for p in pkgs]
        _, queries = osv_online.build_queries(all_pkgs)
        osv_payload = {"endpoint": osv_online.ENDPOINT, "queries": queries}
        records, meta = osv_online.query(all_pkgs, http=osv_http)
        osv_meta.update({"packages_sent": meta["packages_sent"], "endpoint": "api.osv.dev", "error": meta["error"]})
        if meta["truncated"]:
            unchecked.append({"scope": "machine", "project": None, "what": "online OSV",
                              "reason": f"results beyond the detail lookup limit ({osv_online.MAX_DETAILS}) were not evaluated"})
        if meta["error"]:
            unchecked.append({"scope": "machine", "project": None, "what": "online OSV",
                              "reason": f"lookup failed ({meta['error']})"})
        eval_items += osv_online.to_items(records)

    acc = Acc(prev_keys=(prev_snapshot or {}).get("advisory_keys"))
    match_packages(eval_items, pkg_sets, acc, load_crypto())
    vendor_matched = match_vendor(eval_items, [r for s, _, r in rt_records if s == "machine"], acc) \
        if machine_scope else set()
    if machine_scope:
        match_kev_products(eval_items, [r for s, _, r in rt_records if s == "machine"], acc, unchecked)
    evaluate_runtimes(rt_records, runtimes, reference, today, acc, unchecked, vendor_matched)
    evaluate_config(action_sets, acc)
    if runtimes is None:
        unchecked.append({"scope": "machine", "project": None, "what": "runtime EOL table",
                          "reason": "the feed has no runtimes section, so EOL and latest-patch checks were skipped"})
    findings = finalize(acc)

    labels = [lab for lab, _ in projects]
    snapshot = history.build_snapshot(findings, inv_index, labels, machine_scope, eval_items,
                                      acc.advisory_keys, runtimes)
    changes = history.diff(prev_snapshot, snapshot)
    header = {
        "generated_at": now,
        "evaluated_on": today.isoformat(),
        "previous_run": prev_run,
        "tool": {"name": "security-checker", "version": TOOL_VERSION},
        "input": {"verification": verification, "feeds": feeds, "cache_days": cache_days,
                  "advisories": len(usable), "runtimes_as_of": (runtimes or {}).get("fetched_at"),
                  "online_osv": osv_meta},
    }
    rep = reportlib.build(header, {"machine": machine_scope, "projects": labels, "project_source": project_source},
                          findings, changes, unchecked,
                          quarantined)
    with open(REPORT_SCHEMA_PATH, encoding="utf-8") as f:
        rschema = json.load(f)
    errs = validate(rep, rschema)
    if errs:
        raise RuntimeError("report.json failed its own schema: " + "; ".join(errs[:5]))
    return rep, reportlib.render_md(rep), snapshot, osv_payload


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def _write(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def main(argv=None):
    p = argparse.ArgumentParser(description="Local, read-only check (machine + projects)")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--verified-dir", help="folder written by fetch_verify.py (contains verification.json)")
    src.add_argument("--cache-only", action="store_true", help="use only feeds already in the local cache")
    src.add_argument("--unverified-dev-input", help="DEV ONLY: a local feed JSON; report is marked UNVERIFIED")
    p.add_argument("--no-machine", action="store_true", help="skip the machine scope")
    p.add_argument("--project", action="append", default=[], metavar="[NAME=]PATH",
                   help="project folder (lockfiles only); repeatable")
    p.add_argument("--scan-root", help="find projects below this folder (shallow)")
    p.add_argument("--scan-depth", type=int, default=2)
    p.add_argument("--no-config", action="store_true",
                   help="ignore the saved project list (set up with setup.py) for this run")
    p.add_argument("--state-dir", default=None, help="local state folder (default: platform state dir)")
    p.add_argument("--cache-days", type=int, default=feedcache.DEFAULT_DAYS)
    p.add_argument("--no-commands", action="store_true", help="machine scope without starting processes")
    p.add_argument("--online-osv", action="store_true",
                   help="OPT-IN: send package names+versions (only) to api.osv.dev for a full-database check")
    p.add_argument("--today", help=argparse.SUPPRESS)
    p.add_argument("--now", help=argparse.SUPPRESS)
    a = p.parse_args(argv)

    state = os.path.realpath(os.path.expanduser(a.state_dir or default_state_dir()))
    try:
        repo = repo_root_of(HERE)
        if repo and is_inside(state, repo):
            raise InputError("the state folder is inside this repo; use a path outside it")
        scope_unchecked = []
        if a.project or a.scan_root:
            # Explicit flags override the saved list for this run.
            project_source = "flags"
            projects = resolve_projects(a.project, a.scan_root, a.scan_depth)
            for _, path in projects:
                if is_inside(state, path):
                    raise InputError("the state folder is inside a project being checked")
        elif a.no_config:
            project_source = "none"
            projects = []
            scope_unchecked.append({"scope": "project", "project": None, "what": "projects",
                                    "reason": "saved project list ignored (--no-config)"})
        else:
            try:
                cfg = configlib.load(state)
            except configlib.ConfigError as e:
                raise InputError(f"{e}; fix it with setup.py (or use --no-config)") from None
            project_source = "config" if cfg is not None else "none"
            projects, scope_unchecked = resolve_config(cfg, state)
        if a.cache_days < 1:
            raise InputError("--cache-days must be 1 or more")
        today = date.fromisoformat(a.today) if a.today else date.today()
        schema = load_schema()
        ensure_private_dir(state)
        verification = "verified"
        extra = list(scope_unchecked)
        if a.verified_dir:
            path = os.path.join(a.verified_dir, "advisories.json")
            rec = verify_record(path)
            load_doc(path, schema)
            feedcache.add(state, path, rec["sha256"])
        cached, problems = feedcache.load(state, today, a.cache_days)
        docs = []
        for doc in cached:
            try:
                docs.append(check_doc(doc, schema))
            except InputError:
                problems.append({"what": f"feed-cache/{doc.get('tag', '?')}", "reason": "schema validation failed (skipped)"})
        extra += [{"scope": "machine", "project": None, **pr} for pr in problems]
        if a.unverified_dev_input:
            verification = "UNVERIFIED"
            doc = load_doc(a.unverified_dev_input, schema)
            doc.setdefault("tag", os.path.basename(a.unverified_dev_input))
            docs.append(doc)
        if not docs:
            raise InputError("no feed to use; fetch one with fetch_verify.py first")
    except (InputError, OSError, json.JSONDecodeError, ValueError) as e:
        print(f"Input rejected: {e}. Stopping the check.", file=sys.stderr)
        return 2

    prev_dir = history.latest_run(state)
    prev_snapshot = history.load_snapshot(prev_dir) if prev_dir else None
    prev_run = history.load_report_header(prev_dir).get("generated_at") if prev_dir else None

    if a.online_osv:
        print("[online-osv] on: sending only (ecosystem, package name, version) tuples to api.osv.dev. "
              "No paths, file names, project names, hostnames or usernames are sent. "
              "The list sent is saved as osv-request.json in the run folder.", file=sys.stderr)
    now = a.now or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rep, md, snap, payload = check(docs, machine_scope=not a.no_machine, projects=projects, today=today, now=now,
                                   prev_snapshot=prev_snapshot, prev_run=prev_run,
                                   allow_commands=not a.no_commands, online_osv=a.online_osv,
                                   verification=verification, cache_days=a.cache_days, extra_unchecked=extra,
                                   project_source=project_source)
    if a.online_osv:
        osv = rep["header"]["input"]["online_osv"]
        print(f"[online-osv] packages sent: {osv['packages_sent']}"
              + (f", error: {osv['error']}" if osv["error"] else ""), file=sys.stderr)

    run_dir = os.path.join(state, "runs", now[:10], re.sub(r"[^0-9TZ]", "", now[10:]) or "run")
    n, base = 1, run_dir
    while os.path.exists(run_dir):
        n += 1
        run_dir = f"{base}-{n}"
    ensure_private_dir(run_dir)
    _write(os.path.join(run_dir, "report.json"), reportlib.dumps(rep))
    _write(os.path.join(run_dir, "report.md"), md)
    _write(os.path.join(run_dir, "snapshot.json"),
           json.dumps(snap, ensure_ascii=False, indent=1, sort_keys=True) + "\n")
    if payload is not None:
        _write(os.path.join(run_dir, "osv-request.json"), json.dumps(payload, ensure_ascii=False, indent=1) + "\n")
    c = rep["changes"]
    print(json.dumps({"findings": len(rep["findings"]), "by_priority": rep["summary"]["total"],
                      "changes": c["counts"] if c["compared"] else None, "unchecked": len(rep["unchecked"]),
                      "quarantined": len(rep["quarantined"])}, ensure_ascii=False))
    print(f"report: {os.path.join(run_dir, 'report.md')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
