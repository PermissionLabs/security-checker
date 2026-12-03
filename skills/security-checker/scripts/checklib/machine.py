"""Machine-scope inventory: OS, runtimes/toolchains, global packages, crypto
libraries and browsers. Read-only.

Processes are started ONLY from templates.INVENTORY_COMMANDS (fixed argv, no
parameters) with shell=False, a timeout, stdin closed, templates.SAFE_ENV and
an empty temporary working directory. Everything else is read from files
(Info.plist via plistlib, /etc/os-release, ~/.cargo/.crates.toml).
"""
from __future__ import annotations

import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

from . import templates
from .templates import TemplateError

ALLOWED_ARGV = {tuple(v) for v in templates.INVENTORY_COMMANDS.values()}
# Version text is printed on stderr by these.
STDERR_TEMPLATES = {"java.version", "ssh.version"}
# npm ls exits 1 on peer warnings and brew list exits 1 when a tap is
# untrusted, but both still print their listing.
RC1_OK = {"npm.global", "brew.list"}
# macOS ships /usr/bin stubs that open an installer dialog when the real tool
# is missing. Run the guard first; skip the tool when the guard fails.
DARWIN_STUB_GUARDS = {"python3": "xcode.clt", "git": "xcode.clt", "java": "java.home"}
TIMEOUT = 30

BREW_RUNTIME = [  # formula regex -> runtime
    (re.compile(r"^python@3\.\d+$"), "python"), (re.compile(r"^node(@\d+)?$"), "node"),
    (re.compile(r"^go(@1\.\d+)?$"), "go"), (re.compile(r"^openjdk(@\d+)?$"), "java"),
    (re.compile(r"^ruby(@\d\.\d)?$"), "ruby"), (re.compile(r"^php(@\d\.\d)?$"), "php"),
    (re.compile(r"^openssl(@\d(\.\d)?)?$"), "openssl"), (re.compile(r"^rust$"), "rust"),
    (re.compile(r"^git$"), "git"),
]


def run_inventory(template_id, runner=None, timeout=TIMEOUT):
    """Run one allowlisted inventory command. Returns its text output or None."""
    argv = templates.INVENTORY_COMMANDS.get(template_id)
    if argv is None or tuple(argv) not in ALLOWED_ARGV:
        raise TemplateError(f"not an inventory template: {template_id}")
    if runner is not None:
        return runner(list(argv))
    if shutil.which(argv[0]) is None:
        return None
    env = dict(os.environ)
    env.update(templates.SAFE_ENV)
    cwd = tempfile.mkdtemp(prefix="sc-inv-")
    try:
        p = subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout, shell=False,
                           stdin=subprocess.DEVNULL, cwd=cwd, env=env)
    except (OSError, subprocess.TimeoutExpired):
        return None
    finally:
        shutil.rmtree(cwd, ignore_errors=True)
    if p.returncode != 0 and not (p.returncode == 1 and template_id in RC1_OK):
        return None
    out = p.stdout or ""
    if template_id in STDERR_TEMPLATES:
        out += p.stderr or ""
    return out


def _v(rx, text):
    m = re.search(rx, text or "")
    return m.group(1) if m else None


VERSION_PARSERS = {
    "python3.version": ("python", r"Python\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
    "node.version": ("node", r"^v?([0-9]+\.[0-9]+\.[0-9]+)"),
    "go.version": ("go", r"go version go([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
    "java.version": ("java", r'version "([0-9][0-9._]*)'),
    "rustc.version": ("rust", r"rustc\s+([0-9]+\.[0-9]+\.[0-9]+)"),
    "cargo.version": ("cargo", r"cargo\s+([0-9]+\.[0-9]+\.[0-9]+)"),
    "bun.version": ("bun", r"^([0-9]+\.[0-9]+\.[0-9]+)"),
    "deno.version": ("deno", r"deno\s+([0-9]+\.[0-9]+\.[0-9]+)"),
    "ruby.version": ("ruby", r"ruby\s+([0-9]+\.[0-9]+\.[0-9]+)"),
    "php.version": ("php", r"PHP\s+([0-9]+\.[0-9]+\.[0-9]+)"),
    "git.version": ("git", r"git version\s+([0-9]+\.[0-9]+\.[0-9]+)"),
}


def _java_norm(v):
    m = re.match(r"^1\.(\d+)\.0_(\d+)$", v or "")  # 1.8.0_392 -> 8.0.392
    return f"{m.group(1)}.0.{m.group(2)}" if m else v


def collect_machine(runner=None, allow_commands=True, plat=None, home=None, os_release_path="/etc/os-release"):
    """Return {"packages": [...], "runtimes": [...], "unchecked": [...]}."""
    plat = plat or sys.platform
    home = home or os.path.expanduser("~")
    packages, runtimes, unchecked = [], [], []

    def cmd(tid):
        if not allow_commands:
            return None
        argv0 = templates.INVENTORY_COMMANDS[tid][0]
        if runner is None and plat == "darwin" and argv0 in DARWIN_STUB_GUARDS:
            exe = shutil.which(argv0)
            if exe == f"/usr/bin/{argv0}" and run_inventory(DARWIN_STUB_GUARDS[argv0]) is None:
                unchecked.append({"what": argv0, "reason": "not installed (only the macOS system stub)"})
                return None
        out = run_inventory(tid, runner)
        if out is None:
            unchecked.append({"what": " ".join(templates.INVENTORY_COMMANDS[tid][:1]),
                              "reason": "not installed or failed to run"})
        return out

    def rt(name, version, location):
        if version:
            runtimes.append({"runtime": name, "version": version, "location": location})

    # OS ---------------------------------------------------------------------
    if plat == "darwin":
        out = cmd("macos.version")
        if out and re.match(r"^\d+(\.\d+)*$", out.strip()):
            rt("macos", out.strip(), "sw_vers")
    elif plat.startswith("linux"):
        try:
            with open(os_release_path, encoding="utf-8", errors="replace") as f:
                kv = dict(re.findall(r'^([A-Z_]+)="?([^"\n]*)"?$', f.read(), re.MULTILINE))
            os_id, ver = kv.get("ID", ""), kv.get("VERSION_ID", "")
            if re.match(r"^[a-z0-9-]+$", os_id) and re.match(r"^\d+(\.\d+)*$", ver):
                rt(os_id, ver, "/etc/os-release")
        except OSError:
            unchecked.append({"what": "os-release", "reason": "could not read the OS version"})
    else:
        unchecked.append({"what": "OS", "reason": f"OS version check is not supported on {plat}"})

    # Runtimes / toolchains ----------------------------------------------------
    have = {}
    for tid, (name, rx) in VERSION_PARSERS.items():
        if name == "cargo" and "rust" in have:
            continue
        out = cmd(tid)
        v = _v(rx, out)
        if name == "java":
            v = _java_norm(v)
        if name == "cargo":
            name = "rust"
        if v:
            have[name] = v
            rt(name, v, templates.INVENTORY_COMMANDS[tid][0])

    # Crypto / security libraries ---------------------------------------------
    out = cmd("openssl.version")
    if out:
        m = re.match(r"^\s*(OpenSSL|LibreSSL)\s+([0-9][0-9A-Za-z.]*)", out)
        if m:
            rt(m.group(1).lower(), m.group(2), "openssl")
    out = cmd("ssh.version")
    v = _v(r"OpenSSH_([0-9][0-9A-Za-z.]*)", out)
    if v:
        rt("openssh", v, "ssh")

    # Global packages -----------------------------------------------------------
    out = cmd("npm.global")
    if out:
        try:
            for name, meta in sorted((json.loads(out).get("dependencies") or {}).items()):
                ver = (meta or {}).get("version") if isinstance(meta, dict) else None
                packages.append({"ecosystem": "npm", "name": name, "version": ver, "location": "npm -g",
                                 "direct": True})
        except (json.JSONDecodeError, AttributeError):
            unchecked.append({"what": "npm -g", "reason": "JSON parse failed"})
    user_pkgs = set()
    out_user = cmd("pip.user")
    if out_user:
        try:
            for row in json.loads(out_user):
                user_pkgs.add((row["name"], row.get("version")))
        except (json.JSONDecodeError, KeyError, TypeError):
            unchecked.append({"what": "pip --user", "reason": "JSON parse failed"})
    out = cmd("pip.list")
    if out:
        try:
            for row in json.loads(out):
                key = (row["name"], row.get("version"))
                packages.append({"ecosystem": "PyPI", "name": row["name"], "version": row.get("version"),
                                 "location": "pip (user)" if key in user_pkgs else "pip (global)", "direct": True})
        except (json.JSONDecodeError, KeyError, TypeError):
            unchecked.append({"what": "pip", "reason": "JSON parse failed"})
    out = cmd("brew.list")
    if out:
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            for ver in parts[1:]:
                packages.append({"ecosystem": "Homebrew", "name": parts[0], "version": ver, "location": "brew",
                                 "direct": True})
                clean = re.sub(r"_\d+$", "", ver)
                for rx, name in BREW_RUNTIME:
                    if rx.match(parts[0]) and re.match(r"^\d+(\.\d+)*[a-z]?$", clean):
                        rt(name, clean, "brew")
    cargo_home = os.environ.get("CARGO_HOME") or os.path.join(home, ".cargo")
    crates = os.path.join(cargo_home, ".crates.toml")
    if os.path.isfile(crates) and not os.path.islink(crates):
        try:
            with open(crates, "rb") as f:
                data = tomllib.load(f)
            for key in sorted((data.get("v1") or {})):
                parts = key.split()
                if len(parts) >= 2:
                    packages.append({"ecosystem": "crates.io", "name": parts[0], "version": parts[1],
                                     "location": "cargo install", "direct": True})
        except (OSError, tomllib.TOMLDecodeError):
            unchecked.append({"what": "cargo install", "reason": "could not parse .crates.toml"})

    # Browsers --------------------------------------------------------------------
    if plat == "darwin":
        for app, path in sorted(templates.APP_PLISTS.items()):
            try:
                with open(path, "rb") as f:
                    v = plistlib.load(f).get("CFBundleShortVersionString")
                if isinstance(v, str) and re.match(r"^\d+(\.\d+)*$", v):
                    rt(app, v, "Info.plist")
            except (OSError, plistlib.InvalidFileException, ValueError):
                pass
    else:
        unchecked.append({"what": "browsers", "reason": "browser version check is only supported on macOS"})

    return {"packages": packages, "runtimes": runtimes, "unchecked": unchecked}
