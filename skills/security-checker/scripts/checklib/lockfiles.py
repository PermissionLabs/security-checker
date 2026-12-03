"""Project lockfile and manifest parsers (stdlib only).

Files are only READ. Nothing in a project is executed: no package manager, no
build tool (npm, pip, go, cargo, gradle, mvn, bundle, composer ...), no
scripts. Each parser takes file text and returns plain records so it can be
tested without touching the disk.

Safety rules for reading
  * only regular files (symlinks are not followed), size-capped
  * XML with a DTD or entity declaration is refused
  * names and versions found here are DATA. They are matched in Python and are
    only placed into a suggested command after templates.validate_name /
    validate_version accept them.
"""
from __future__ import annotations

import glob
import json
import os
import re
import stat
import tomllib
import xml.etree.ElementTree as ET

MAX_FILE_BYTES = 64 * 1024 * 1024


class LockfileError(ValueError):
    pass


# --------------------------------------------------------------------------
# File access
# --------------------------------------------------------------------------
def read_text(path: str) -> str | None:
    """Return file text, or None when the path is not a regular file. Raises
    LockfileError when the file is too large."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    if st.st_size > MAX_FILE_BYTES:
        raise LockfileError("file too large")
    with open(path, "rb") as f:
        return f.read(MAX_FILE_BYTES + 1).decode("utf-8", errors="replace")


def _numeric(v) -> str | None:
    v = str(v or "").strip()
    return v if re.match(r"^[0-9][0-9A-Za-z.+_~-]{0,63}$", v) else None


def _split_name_version(spec: str):
    """'@scope/name@1.2.3' -> ('@scope/name', '1.2.3')."""
    i = spec.rfind("@")
    if i <= 0:
        return None, None
    return spec[:i], spec[i + 1:]


# --------------------------------------------------------------------------
# JavaScript
# --------------------------------------------------------------------------
def parse_package_json_direct(text: str) -> set[str]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise LockfileError("package.json: invalid JSON") from e
    names = set()
    for k in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(k) if isinstance(data, dict) else None
        if isinstance(deps, dict):
            names.update(n for n in deps if isinstance(n, str))
    return names


def parse_package_lock(text: str) -> list[tuple[str, str]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise LockfileError("package-lock.json: invalid JSON") from e
    out = []
    pkgs = data.get("packages") if isinstance(data, dict) else None
    if isinstance(pkgs, dict) and pkgs:
        for path, meta in pkgs.items():
            if not path or "node_modules/" not in path or not isinstance(meta, dict) or meta.get("link"):
                continue
            name = meta.get("name") or path.rsplit("node_modules/", 1)[1]
            ver = _numeric(meta.get("version"))
            if ver:
                out.append((name, ver))
        return out

    def walk(deps):
        for name, meta in (deps or {}).items():
            if isinstance(meta, dict):
                ver = _numeric(meta.get("version"))
                if ver:
                    out.append((name, ver))
                walk(meta.get("dependencies"))
    walk(data.get("dependencies") if isinstance(data, dict) else None)
    return out


_PNPM_V6 = re.compile(r"^  '?/?((?:@[^/@\s']+/)?[^@\s'/(]+)@([0-9][^:(\s']*)")
_PNPM_V5 = re.compile(r"^  '?/((?:@[^/\s']+/)?[^/@\s']+)/([0-9][^:_(\s']*)")


def parse_pnpm_lock(text: str) -> list[tuple[str, str]]:
    out, in_pkgs = [], False
    for line in text.splitlines():
        if re.match(r"^(packages|snapshots):", line):
            in_pkgs = True
            continue
        if in_pkgs and re.match(r"^\S", line):
            in_pkgs = False
        if not in_pkgs:
            continue
        m = _PNPM_V6.match(line) or _PNPM_V5.match(line)
        if m:
            out.append((m.group(1), m.group(2)))
    return out


def parse_yarn_lock(text: str) -> list[tuple[str, str]]:
    """yarn v1 and berry (v2+) lockfiles."""
    out, name, skip = [], None, False
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            header = line.rstrip().rstrip(":")
            first = header.split(",")[0].strip().strip('"')
            if first.startswith("__metadata"):
                name, skip = None, True
                continue
            at = first.find("@", 1)
            name = first[:at] if at > 0 else None
            skip = any(x in first for x in ("@workspace:", "@link:", "@file:", "@portal:"))
            continue
        m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?\s*$', line)
        if m and name and not skip:
            ver = _numeric(m.group(1))
            if ver:
                out.append((name, ver))
            name = None
    return out


def _strip_jsonc(text: str) -> str:
    """Remove // comments and trailing commas outside strings (bun.lock)."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
        elif c == "/" and text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif c == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "}]":
                i += 1
                continue
            out.append(c)
        else:
            out.append(c)
        i += 1
    return "".join(out)


def parse_bun_lock(text: str) -> list[tuple[str, str]]:
    try:
        data = json.loads(_strip_jsonc(text))
    except json.JSONDecodeError as e:
        raise LockfileError("bun.lock: invalid JSONC") from e
    out = []
    for _key, val in sorted((data.get("packages") or {}).items()):
        if isinstance(val, list) and val and isinstance(val[0], str):
            name, ver = _split_name_version(val[0])
            ver = _numeric(ver)
            if name and ver:
                out.append((name, ver))
    return out


# --------------------------------------------------------------------------
# Python
# --------------------------------------------------------------------------
def _toml(text, label):
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise LockfileError(f"{label}: invalid TOML") from e


def parse_uv_lock(text: str) -> list[tuple[str, str]]:
    out = []
    for pkg in _toml(text, "uv.lock").get("package", []):
        if not isinstance(pkg, dict) or not pkg.get("name"):
            continue
        src = pkg.get("source") or {}
        if any(k in src for k in ("editable", "virtual", "directory", "path")):
            continue  # the project itself or a local path
        ver = _numeric(pkg.get("version"))
        if ver:
            out.append((pkg["name"], ver))
    return out


def parse_poetry_lock(text: str) -> list[tuple[str, str]]:
    out = []
    for pkg in _toml(text, "poetry.lock").get("package", []):
        if isinstance(pkg, dict) and pkg.get("name"):
            src = pkg.get("source") or {}
            if src.get("type") in ("directory", "file"):
                continue
            ver = _numeric(pkg.get("version"))
            if ver:
                out.append((pkg["name"], ver))
    return out


def parse_pipfile_lock(text: str) -> list[tuple[str, str]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise LockfileError("Pipfile.lock: invalid JSON") from e
    out = []
    for section in ("default", "develop"):
        for name, meta in sorted((data.get(section) or {}).items()):
            if isinstance(meta, dict):
                ver = _numeric(str(meta.get("version") or "").lstrip("="))
                if ver:
                    out.append((name, ver))
    return out


_REQ_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([0-9][^\s;#,\\]*)")


def parse_requirements(text: str) -> tuple[list[tuple[str, str]], int]:
    """Return (pinned packages, number of unpinned requirement lines)."""
    out, unpinned = [], 0
    joined = re.sub(r"\\\r?\n", " ", text)
    for raw in joined.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith(("#", "-")):
            continue
        m = _REQ_PIN.match(line)
        ver = _numeric(m.group(2)) if m else None
        if m and ver:
            out.append((m.group(1), ver))
        elif re.match(r"^[A-Za-z0-9]", line):
            unpinned += 1
    return out, unpinned


# --------------------------------------------------------------------------
# Go
# --------------------------------------------------------------------------
_GO_REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._~/-]*)\s+(v[0-9][^\s]*)")


def parse_go_mod(text: str) -> dict:
    """Return {"requires": [(module, version)], "go": str|None,
    "toolchain": str|None, "local_replaces": int}."""
    req, replaces = {}, []
    go_ver = toolchain = None
    block = None
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if block:
            if line == ")":
                block = None
                continue
            stmt = f"{block} {line}"
        else:
            m = re.match(r"^(require|replace|exclude|retract)\s*\($", line)
            if m:
                block = m.group(1)
                continue
            stmt = line
        kw, _, rest = stmt.partition(" ")
        rest = rest.strip()
        if kw == "go":
            go_ver = _numeric(rest)
        elif kw == "toolchain":
            go_ver_tc = rest[2:] if rest.startswith("go") else None
            toolchain = _numeric(go_ver_tc)
        elif kw == "require":
            m = _GO_REQ.match(rest)
            if m:
                req[m.group(1)] = m.group(2)[1:]
        elif kw == "replace":
            replaces.append(rest)
    local = 0
    for r in replaces:
        left, _, right = r.partition("=>")
        old = left.split()[0] if left.split() else ""
        parts = right.split()
        if len(parts) == 2 and parts[1].startswith("v"):
            if old in req:
                del req[old]
            req[parts[0]] = parts[1][1:]
        elif parts:
            local += 1
            req.pop(old, None)
    return {"requires": sorted(req.items()), "go": go_ver, "toolchain": toolchain, "local_replaces": local}


def parse_go_sum(text: str) -> list[tuple[str, str]]:
    """Highest version per module among entries whose module zip was hashed
    (lines without the /go.mod suffix)."""
    from .versions import VersionError, compare
    best = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 3 or parts[1].endswith("/go.mod") or not parts[1].startswith("v"):
            continue
        mod, ver = parts[0], parts[1][1:]
        if not _numeric(ver):
            continue
        try:
            if mod not in best or compare("go", ver, best[mod]) > 0:
                best[mod] = ver
        except VersionError:
            continue
    return sorted(best.items())


# --------------------------------------------------------------------------
# Rust, Java, Ruby, PHP
# --------------------------------------------------------------------------
def parse_cargo_lock(text: str) -> list[tuple[str, str]]:
    out = []
    for pkg in _toml(text, "Cargo.lock").get("package", []):
        if isinstance(pkg, dict) and pkg.get("name") and pkg.get("source"):
            ver = _numeric(pkg.get("version"))
            if ver:
                out.append((pkg["name"], ver))
    return out


def parse_gradle_lockfile(text: str) -> list[tuple[str, str]]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("empty="):
            continue
        coord = line.split("=", 1)[0]
        parts = coord.split(":")
        if len(parts) == 3:
            ver = _numeric(parts[2])
            if ver:
                out.append((f"{parts[0]}:{parts[1]}", ver))
    return out


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def parse_pom(text: str) -> tuple[list[tuple[str, str]], int]:
    """Explicit dependency versions only (literal or ${property} defined in
    the same file). Returns (packages, unresolved_count). Parent POMs, BOM
    imports and version ranges are not resolved: Maven is never run."""
    head = text[:65536]
    if "<!DOCTYPE" in head or "<!ENTITY" in head:
        raise LockfileError("pom.xml: DTD/entity declarations are refused")
    try:
        root = ET.fromstring(text.encode("utf-8"))
    except ET.ParseError as e:
        raise LockfileError("pom.xml: invalid XML") from e
    props = {}
    for child in root:
        name = _local(child.tag)
        if name == "properties":
            for p in child:
                props[_local(p.tag)] = (p.text or "").strip()
        elif name == "version":
            props["project.version"] = (child.text or "").strip()
    out, unresolved = [], 0
    for dep in root.iter():
        if _local(dep.tag) != "dependency":
            continue
        fields = {_local(c.tag): (c.text or "").strip() for c in dep}
        g, a, v = fields.get("groupId"), fields.get("artifactId"), fields.get("version", "")
        if not g or not a:
            continue
        m = re.fullmatch(r"\$\{([A-Za-z0-9._-]+)\}", v)
        if m:
            v = props.get(m.group(1), "")
        ver = _numeric(v)
        if ver:
            out.append((f"{g}:{a}", ver))
        else:
            unresolved += 1
    return out, unresolved


def parse_gemfile_lock(text: str) -> tuple[list[tuple[str, str]], str | None]:
    """Return (gems, ruby version from 'RUBY VERSION' or None)."""
    out, section, in_specs, ruby = [], None, False, None
    for line in text.splitlines():
        if line and not line[0].isspace():
            section, in_specs = line.strip(), False
            continue
        if section == "RUBY VERSION":
            m = re.match(r"^\s+ruby\s+([0-9][0-9.]*)", line)
            if m:
                ruby = m.group(1)
            continue
        if section not in ("GEM", "GIT"):
            continue
        if line.strip() == "specs:":
            in_specs = True
            continue
        m = re.match(r"^ {4}([A-Za-z0-9][A-Za-z0-9._-]*) \(([^)]+)\)\s*$", line)
        if in_specs and m:
            ver = m.group(2)
            pm = re.match(r"^([0-9][0-9A-Za-z.]*)(?:-[A-Za-z].*)?$", ver)  # strip platform suffix
            ver = _numeric(pm.group(1)) if pm else None
            if ver:
                out.append((m.group(1), ver))
    return out, ruby


def parse_composer_lock(text: str) -> list[tuple[str, str]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise LockfileError("composer.lock: invalid JSON") from e
    out = []
    for section in ("packages", "packages-dev"):
        for pkg in data.get(section) or []:
            if isinstance(pkg, dict) and pkg.get("name"):
                ver = _numeric(str(pkg.get("version") or "").lstrip("v"))
                if ver:
                    out.append((pkg["name"], ver))
    return out


_USES = re.compile(r"uses:\s*['\"]?([A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._/-]+)@([A-Za-z0-9._/-]+)")


def parse_workflow(text: str) -> list[tuple[str, str]]:
    """GitHub Actions `uses: owner/repo[/path]@ref` (local and docker refs skipped)."""
    return [(m.group(1), m.group(2)) for line in text.splitlines() for m in [_USES.search(line)] if m]


# --------------------------------------------------------------------------
# Runtime requirement files
# --------------------------------------------------------------------------
_TOOL_VERSIONS_MAP = {"nodejs": "node", "node": "node", "python": "python", "golang": "go", "go": "go",
                      "java": "java", "ruby": "ruby", "rust": "rust", "php": "php", "bun": "bun", "deno": "deno"}


def _first_version(s):
    m = re.search(r"(?<![0-9A-Za-z])v?([0-9]+(?:\.[0-9]+){0,3})", s or "")
    return m.group(1) if m else None


def parse_runtime_files(read) -> list[tuple[str, str, str]]:
    """`read(name)` returns file text or None. Returns (runtime, version, file)."""
    out = []

    def first_line(name):
        t = read(name)
        if t is None:
            return None
        for line in t.splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                return line
        return None

    for name in (".nvmrc", ".node-version"):
        line = first_line(name)
        if line and re.match(r"^v?[0-9]", line):
            v = _first_version(line)
            if v:
                out.append(("node", v, name))
    line = first_line(".python-version")
    if line and re.match(r"^[0-9]", line):
        out.append(("python", _first_version(line), ".python-version"))
    line = first_line(".ruby-version")
    if line and re.match(r"^(ruby-)?[0-9]", line):
        out.append(("ruby", _first_version(line), ".ruby-version"))
    line = first_line(".java-version")
    if line and re.match(r"^[0-9]", line):
        out.append(("java", _first_version(line), ".java-version"))
    t = read(".sdkmanrc")
    if t:
        m = re.search(r"^java=([0-9][^\s-]*)", t, re.MULTILINE)
        if m:
            out.append(("java", _first_version(m.group(1)), ".sdkmanrc"))
    t = read(".tool-versions")
    if t:
        for line in t.splitlines():
            parts = line.split("#", 1)[0].split()
            if len(parts) >= 2 and parts[0] in _TOOL_VERSIONS_MAP:
                v = _first_version(parts[1].split("-", 1)[-1] if not parts[1][:1].isdigit() else parts[1])
                if v:
                    out.append((_TOOL_VERSIONS_MAP[parts[0]], v, ".tool-versions"))
    line = first_line("rust-toolchain")
    if line and re.match(r"^[0-9]", line):
        out.append(("rust", _first_version(line), "rust-toolchain"))
    t = read("rust-toolchain.toml")
    if t:
        try:
            ch = (tomllib.loads(t).get("toolchain") or {}).get("channel", "")
        except tomllib.TOMLDecodeError:
            ch = ""
        if isinstance(ch, str) and re.match(r"^[0-9]", ch):
            out.append(("rust", _first_version(ch), "rust-toolchain.toml"))
    return [(r, v, f) for r, v, f in out if v]


# --------------------------------------------------------------------------
# Project scan
# --------------------------------------------------------------------------
JS_LOCKS = (("package-lock.json", parse_package_lock), ("npm-shrinkwrap.json", parse_package_lock),
            ("pnpm-lock.yaml", parse_pnpm_lock), ("yarn.lock", parse_yarn_lock), ("bun.lock", parse_bun_lock))
MANIFEST_NAMES = {
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock",
    "bun.lockb", "uv.lock", "poetry.lock", "Pipfile.lock", "Pipfile", "pyproject.toml", "go.mod", "go.sum",
    "Cargo.lock", "Cargo.toml", "gradle.lockfile", "build.gradle", "build.gradle.kts", "pom.xml",
    "Gemfile.lock", "Gemfile", "composer.lock", "composer.json",
}


ECOSYSTEM_BY_NAME = {
    "package.json": "npm", "package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "pnpm-lock.yaml": "npm",
    "yarn.lock": "npm", "bun.lock": "npm", "bun.lockb": "npm",
    "uv.lock": "PyPI", "poetry.lock": "PyPI", "Pipfile.lock": "PyPI", "Pipfile": "PyPI", "pyproject.toml": "PyPI",
    "go.mod": "Go", "go.sum": "Go", "Cargo.lock": "crates.io", "Cargo.toml": "crates.io",
    "gradle.lockfile": "Maven", "build.gradle": "Maven", "build.gradle.kts": "Maven", "pom.xml": "Maven",
    "Gemfile.lock": "RubyGems", "Gemfile": "RubyGems", "composer.lock": "Packagist", "composer.json": "Packagist",
}


def _is_requirements(name: str) -> bool:
    return name.startswith("requirements") and name.endswith(".txt")


def manifest_names(names) -> list[str]:
    """Supported lockfile/manifest names among `names` (file names only)."""
    return sorted(n for n in names if n in MANIFEST_NAMES or _is_requirements(n))


def ecosystems_for(names) -> list[str]:
    """Ecosystems implied by file names alone; nothing is opened or read."""
    return sorted({"PyPI" if _is_requirements(n) else ECOSYSTEM_BY_NAME[n] for n in manifest_names(names)})


def looks_like_project(path: str) -> bool:
    try:
        names = os.listdir(path)
    except OSError:
        return False
    return bool(manifest_names(names))


def scan_project(proj: str) -> dict:
    """Parse one project directory (top level + .github/workflows).
    Returns {"packages": [...], "runtimes": [...], "unchecked": [...], "actions": [...]}
    with file names relative to the project."""
    packages, runtimes, unchecked, actions = [], [], [], []

    def read(name):
        try:
            return read_text(os.path.join(proj, name))
        except (LockfileError, OSError) as e:
            unchecked.append({"what": name, "reason": f"read failed ({e})"})
            return None

    def add(eco, items, fname, direct=None):
        for name, ver in items:
            packages.append({"ecosystem": eco, "name": name, "version": ver, "location": fname,
                             "direct": (name in direct) if direct is not None else None})

    def run(fname, fn):
        text = read(fname)
        if text is None:
            return None
        try:
            return fn(text)
        except LockfileError as e:
            unchecked.append({"what": fname, "reason": f"parse failed ({e})"})
            return None

    # JavaScript
    direct = None
    pj = read("package.json")
    if pj is not None:
        try:
            direct = parse_package_json_direct(pj)
        except LockfileError as e:
            unchecked.append({"what": "package.json", "reason": f"parse failed ({e})"})
    found_js = False
    for fname, fn in JS_LOCKS:
        res = run(fname, fn)
        if res is not None:
            found_js = True
            add("npm", res, fname, direct)
    if os.path.lexists(os.path.join(proj, "bun.lockb")) and not os.path.lexists(os.path.join(proj, "bun.lock")):
        unchecked.append({"what": "bun.lockb", "reason": "binary lockfile is not read (needs the bun.lock text format)"})
    elif pj is not None and not found_js:
        unchecked.append({"what": "package.json", "reason": "no lockfile: installed versions unknown"})

    # Python
    found_py = False
    for fname, fn in (("uv.lock", parse_uv_lock), ("poetry.lock", parse_poetry_lock),
                      ("Pipfile.lock", parse_pipfile_lock)):
        res = run(fname, fn)
        if res is not None:
            found_py = True
            add("PyPI", res, fname)
    for p in sorted(glob.glob(os.path.join(glob.escape(proj), "requirements*.txt"))):
        fname = os.path.basename(p)
        res = run(fname, parse_requirements)
        if res is not None:
            found_py = True
            pinned, unpinned = res
            add("PyPI", pinned, fname)
            if unpinned:
                unchecked.append({"what": fname, "reason": f"{unpinned} requirement(s) without a pinned version (only == pins are checked)"})
    if not found_py and (os.path.lexists(os.path.join(proj, "pyproject.toml"))
                         or os.path.lexists(os.path.join(proj, "Pipfile"))):
        unchecked.append({"what": "pyproject.toml/Pipfile", "reason": "no lockfile: installed versions unknown"})

    # Go
    gm = run("go.mod", parse_go_mod)
    in_mod = set()
    if gm is not None:
        add("Go", gm["requires"], "go.mod")
        in_mod = {m for m, _ in gm["requires"]}
        if gm["toolchain"] or gm["go"]:
            runtimes.append({"runtime": "go", "version": gm["toolchain"] or gm["go"], "location": "go.mod"})
        if gm["local_replaces"]:
            unchecked.append({"what": "go.mod", "reason": f"{gm['local_replaces']} local-path replace(s) not checked"})
    gs = run("go.sum", parse_go_sum)
    if gs is not None:
        add("Go", [(m, v) for m, v in gs if m not in in_mod], "go.sum")

    # Rust
    res = run("Cargo.lock", parse_cargo_lock)
    if res is not None:
        add("crates.io", res, "Cargo.lock")
    elif os.path.lexists(os.path.join(proj, "Cargo.toml")):
        unchecked.append({"what": "Cargo.toml", "reason": "no Cargo.lock: installed versions unknown"})

    # Java
    found_gradle = False
    for p in sorted(glob.glob(os.path.join(glob.escape(proj), "*gradle.lockfile"))
                    + glob.glob(os.path.join(glob.escape(proj), "gradle", "dependency-locks", "*.lockfile"))):
        fname = os.path.relpath(p, proj)
        res = run(fname, parse_gradle_lockfile)
        if res is not None:
            found_gradle = True
            add("Maven", res, fname)
    if not found_gradle and (os.path.lexists(os.path.join(proj, "build.gradle"))
                             or os.path.lexists(os.path.join(proj, "build.gradle.kts"))):
        unchecked.append({"what": "build.gradle", "reason": "no gradle.lockfile: cannot resolve without running Gradle"})
    res = run("pom.xml", parse_pom)
    if res is not None:
        pom_pkgs, unresolved = res
        add("Maven", pom_pkgs, "pom.xml")
        if unresolved:
            unchecked.append({"what": "pom.xml", "reason": f"{unresolved} dependency(ies) without an explicit version (parent POMs and BOMs are not resolved)"})

    # Ruby
    res = run("Gemfile.lock", parse_gemfile_lock)
    if res is not None:
        gems, ruby = res
        add("RubyGems", gems, "Gemfile.lock")
        if ruby:
            runtimes.append({"runtime": "ruby", "version": ruby, "location": "Gemfile.lock"})
    elif os.path.lexists(os.path.join(proj, "Gemfile")):
        unchecked.append({"what": "Gemfile", "reason": "no Gemfile.lock: installed versions unknown"})

    # PHP
    res = run("composer.lock", parse_composer_lock)
    if res is not None:
        add("Packagist", res, "composer.lock")
    elif os.path.lexists(os.path.join(proj, "composer.json")):
        unchecked.append({"what": "composer.json", "reason": "no composer.lock: installed versions unknown"})

    # GitHub Actions
    wf_dir = os.path.join(proj, ".github", "workflows")
    if os.path.isdir(wf_dir) and not os.path.islink(wf_dir):
        for p in sorted(glob.glob(os.path.join(glob.escape(wf_dir), "*.y*ml"))):
            fname = os.path.relpath(p, proj)
            res = run(fname, parse_workflow)
            for name, ref in res or []:
                actions.append({"name": name, "ref": ref, "location": fname})
                ver = ref.lstrip("v") if re.match(r"^v?\d+(\.\d+)*$", ref) else None
                if ver:
                    packages.append({"ecosystem": "GitHub Actions", "name": name, "version": ver,
                                     "location": fname, "direct": True})

    # Runtime requirements
    for rt, ver, fname in parse_runtime_files(read):
        runtimes.append({"runtime": rt, "version": ver, "location": fname})

    seen, uniq = set(), []
    for p in packages:
        k = (p["ecosystem"], p["name"], p["version"], p["location"])
        if k not in seen:
            seen.add(k)
            uniq.append(p)
    return {"packages": uniq, "runtimes": runtimes, "unchecked": unchecked, "actions": actions}


SKIP_DIRS = {"node_modules", ".git", ".hg", ".svn", "vendor", "target", ".venv", "venv", "env", "dist", "build",
             "__pycache__", ".tox", ".mypy_cache", ".next", ".cache", "Pods", ".gradle", ".idea", ".vscode"}


def discover_projects(root: str, depth: int = 2) -> list[str]:
    """Shallow walk below `root` (symlinked directories are not followed)."""
    found = []

    def walk(d, level):
        if looks_like_project(d):
            found.append(d)
        if level >= depth:
            return
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError:
            return
        for e in entries:
            if e.name in SKIP_DIRS or e.name.startswith("."):
                continue
            try:
                if e.is_dir(follow_symlinks=False):
                    walk(e.path, level + 1)
            except OSError:
                continue
    walk(root, 0)
    return found
