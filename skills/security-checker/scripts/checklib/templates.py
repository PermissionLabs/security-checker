"""Fixed command templates.

Rules (see README "Command safety"):
  * Every command is an argv list built here from a fixed template. Nothing is
    ever passed to a shell, and no string from a feed is executed as a command.
  * Template parameters (package names, versions) are validated with strict
    per-ecosystem regular expressions before they are placed into argv. A
    value that fails validation raises TemplateError and the item is skipped.
  * Values may never start with "-" (option injection) and may not contain
    whitespace, quotes, shell metacharacters or control characters.
  * CHECK templates that run a process take no parameters at all: they collect
    an inventory and matching happens in Python. FIX templates are only ever
    printed as suggestions for a human to review; this code never runs them.
"""
from __future__ import annotations

import re
import shlex

MAX_LEN = 214


class TemplateError(ValueError):
    pass


_NAME_RES = {
    # npm: optional @scope/, lowercase legacy names may include uppercase.
    "npm": re.compile(r"^(?:@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*$"),
    "pypi": re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$"),
    "crates.io": re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$"),
    "go": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~-]*(?:/[A-Za-z0-9][A-Za-z0-9._~-]*)*$"),
    "github actions": re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$"),
    "homebrew": re.compile(r"^[a-z0-9][a-z0-9+._@-]*$"),
    # Maven coordinates are "groupId:artifactId".
    "maven": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*:[A-Za-z0-9][A-Za-z0-9._-]*$"),
    "rubygems": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$"),
    "packagist": re.compile(r"^[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*$"),
}
_VERSION_RE = re.compile(r"^v?[0-9]+(?:\.[0-9A-Za-z]+)*(?:[-+][0-9A-Za-z.-]+)?$")
_FORBIDDEN = re.compile(r"[\s'\"`$;&|<>(){}\[\]\\!*?#~%^=,\x00-\x1f\x7f]")


def validate_name(ecosystem: str, name: str) -> str:
    eco = (ecosystem or "").lower()
    if not isinstance(name, str) or not name or len(name) > MAX_LEN:
        raise TemplateError("invalid package name length")
    if name.startswith("-") or ".." in name:
        raise TemplateError("package name may not start with '-' or contain '..'")
    rx = _NAME_RES.get(eco)
    if rx is None:
        raise TemplateError(f"no name rule for ecosystem {ecosystem!r}")
    # npm allows "~" inside names and Maven needs ":"; everything else from the
    # forbidden set is rejected.
    bad = _FORBIDDEN.findall(name.replace("~", "")) if eco == "npm" else _FORBIDDEN.findall(name)
    if eco != "maven" and ":" in name:
        bad = bad + [":"]
    if bad or not rx.match(name):
        raise TemplateError(f"package name fails {eco} rule")
    return name


def validate_version(version: str) -> str:
    if not isinstance(version, str) or not version or len(version) > 64:
        raise TemplateError("invalid version length")
    if version.startswith("-") or _FORBIDDEN.search(version) or not _VERSION_RE.match(version):
        raise TemplateError("version fails rule")
    return version


# --------------------------------------------------------------------------
# CHECK templates: inventory collectors. Process-running ones take NO params.
# --------------------------------------------------------------------------
# Machine scope only. They are started with shell=False, a timeout, stdin
# closed, an empty temporary working directory (so no project config such as
# rust-toolchain.toml, .npmrc or go.mod is picked up) and SAFE_ENV below.
INVENTORY_COMMANDS: dict[str, list[str]] = {
    # OS
    "macos.version": ["sw_vers", "-productVersion"],
    # guards for macOS /usr/bin stubs that would open an installer dialog
    "xcode.clt": ["xcode-select", "-p"],
    "java.home": ["/usr/libexec/java_home"],
    # runtimes and toolchains
    "python3.version": ["python3", "--version"],
    "node.version": ["node", "--version"],
    "go.version": ["go", "version"],
    "java.version": ["java", "-version"],
    "rustc.version": ["rustc", "--version"],
    "cargo.version": ["cargo", "--version"],
    "bun.version": ["bun", "--version"],
    "deno.version": ["deno", "--version"],
    "ruby.version": ["ruby", "--version"],
    "php.version": ["php", "--version"],
    "git.version": ["git", "--version"],
    # crypto / security libraries
    "openssl.version": ["openssl", "version"],
    "ssh.version": ["ssh", "-V"],
    # global packages (read-only listings)
    "npm.global": ["npm", "ls", "-g", "--depth=0", "--json"],
    "pip.list": ["python3", "-m", "pip", "list", "--format=json", "--disable-pip-version-check"],
    "pip.user": ["python3", "-m", "pip", "list", "--user", "--format=json", "--disable-pip-version-check"],
    "brew.list": ["brew", "list", "--versions"],
}

# Environment overrides for inventory commands: no update checks, no
# telemetry, no automatic toolchain downloads.
SAFE_ENV: dict[str, str] = {
    "NO_UPDATE_NOTIFIER": "1",
    "npm_config_update_notifier": "false",
    "npm_config_fund": "false",
    "npm_config_audit": "false",
    "PIP_DISABLE_PIP_VERSION_CHECK": "1",
    "PIP_NO_INPUT": "1",
    "HOMEBREW_NO_AUTO_UPDATE": "1",
    "HOMEBREW_NO_ANALYTICS": "1",
    "HOMEBREW_NO_ENV_HINTS": "1",
    "GOTOOLCHAIN": "local",
    "RUSTUP_AUTO_INSTALL": "0",
    "DENO_NO_UPDATE_CHECK": "1",
    "DO_NOT_TRACK": "1",
}

# Application bundles read with plistlib (no process is started).
APP_PLISTS: dict[str, str] = {
    "chrome": "/Applications/Google Chrome.app/Contents/Info.plist",
    "safari": "/Applications/Safari.app/Contents/Info.plist",
    "firefox": "/Applications/Firefox.app/Contents/Info.plist",
    "edge": "/Applications/Microsoft Edge.app/Contents/Info.plist",
    "brave": "/Applications/Brave Browser.app/Contents/Info.plist",
}

# Item-level check templates. argv here is informational for humans; the
# skill re-derives it and refuses items whose feed argv differs.
_CHECK_TEMPLATES = {
    "npm.package": lambda p: ["npm", "ls", validate_name("npm", p["name"]), "--all"],
    "pypi.package": lambda p: ["python3", "-m", "pip", "show", validate_name("pypi", p["name"])],
    "crates.package": lambda p: ["cargo", "tree", "-i", validate_name("crates.io", p["name"])],
    "go.module": lambda p: ["go", "list", "-m", "all"],
    "actions.uses": lambda p: ["grep", "-RnF", validate_name("github actions", p["name"]) + "@", ".github/workflows"],
    "brew.formula": lambda p: ["brew", "list", "--versions", validate_name("homebrew", p["name"])],
    "macos.version": lambda p: ["sw_vers", "-productVersion"],
    "app.chrome": lambda p: ["plistlib", APP_PLISTS["chrome"], "CFBundleShortVersionString"],
    "node.version": lambda p: ["node", "--version"],
}

ECOSYSTEM_CHECK = {
    "npm": "npm.package",
    "pypi": "pypi.package",
    "crates.io": "crates.package",
    "go": "go.module",
    "github actions": "actions.uses",
}


def check_argv(template_id: str, params: dict | None = None) -> list[str]:
    fn = _CHECK_TEMPLATES.get(template_id)
    if fn is None:
        raise TemplateError(f"unknown check template {template_id!r}")
    return list(fn(params or {}))


# --------------------------------------------------------------------------
# FIX templates: suggestions only. Never executed by this project.
# --------------------------------------------------------------------------
def _ver(p):
    return validate_version(p["version"])


_FIX_TEMPLATES = {
    "npm.upgrade": lambda p: ["npm", "install", f"{validate_name('npm', p['name'])}@{_ver(p)}"],
    "npm.upgrade_global": lambda p: ["npm", "install", "-g", f"{validate_name('npm', p['name'])}@{_ver(p)}"],
    "npm.remove": lambda p: ["npm", "uninstall", validate_name("npm", p["name"])],
    "npm.remove_global": lambda p: ["npm", "uninstall", "-g", validate_name("npm", p["name"])],
    "pnpm.update": lambda p: ["pnpm", "update", f"{validate_name('npm', p['name'])}@{_ver(p)}"],
    "yarn.up": lambda p: ["yarn", "up", f"{validate_name('npm', p['name'])}@{_ver(p)}"],
    "bun.update": lambda p: ["bun", "add", f"{validate_name('npm', p['name'])}@{_ver(p)}"],
    "uv.upgrade": lambda p: ["uv", "lock", "--upgrade-package", f"{validate_name('pypi', p['name'])}>={_ver(p)}"],
    "poetry.update": lambda p: ["poetry", "update", validate_name("pypi", p["name"])],
    "pipenv.update": lambda p: ["pipenv", "update", validate_name("pypi", p["name"])],
    "bundle.update": lambda p: ["bundle", "update", "--conservative", validate_name("rubygems", p["name"])],
    "composer.update": lambda p: ["composer", "update", validate_name("packagist", p["name"]), "--with-dependencies"],
    "pypi.upgrade": lambda p: ["python3", "-m", "pip", "install", "--upgrade", f"{validate_name('pypi', p['name'])}>={_ver(p)}"],
    "pypi.remove": lambda p: ["python3", "-m", "pip", "uninstall", validate_name("pypi", p["name"])],
    "crates.update": lambda p: ["cargo", "update", "-p", validate_name("crates.io", p["name"]), "--precise", _ver(p)],
    "go.get": lambda p: ["go", "get", f"{validate_name('go', p['name'])}@v{_ver(p).lstrip('v')}"],
    "brew.upgrade": lambda p: ["brew", "upgrade", validate_name("homebrew", p["name"])],
    "macos.softwareupdate_list": lambda p: ["softwareupdate", "--list"],
    "manual": lambda p: [],
}

# Human-readable notes are fixed strings chosen by template id, never feed text.
FIX_NOTES = {
    "npm.remove": "Malicious package. Remove it, then rotate tokens and keys on any machine where it ran.",
    "pypi.remove": "Malicious package. Remove it, then rotate tokens and keys on any machine where it ran.",
    "macos.softwareupdate_list": "Install from System Settings > General > Software Update. This command only lists available updates.",
    "chrome.manual": "Update from the Chrome menu > Help > About Google Chrome, then relaunch.",
    "node.manual": "Upgrade to the latest security release of this line, using however you installed Node.js (official installer, Homebrew, version manager).",
    "manual": "No suggested command. Check the linked primary advisory.",
    "project.dir": "Run in the project folder. It changes the lockfile, so test before committing.",
}


def fix_argv(template_id: str, params: dict | None = None) -> list[str]:
    fn = _FIX_TEMPLATES.get(template_id)
    if fn is None:
        raise TemplateError(f"unknown fix template {template_id!r}")
    return list(fn(params or {}))


def display(argv: list[str]) -> str:
    """Render argv for display only (copy-paste by a human)."""
    return shlex.join(argv)
