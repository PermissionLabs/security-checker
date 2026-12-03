"""Version parsing and affected-range matching (stdlib only).

Supported orderings:
  - semver  : npm, crates.io, Go (leading "v" allowed), GitHub Actions, Packagist
  - pep440  : PyPI (epoch, release, pre/post/dev; local segment ignored)
  - generic : dotted numeric (macOS, Chrome, Node.js, Homebrew and others)

Ranges use the OSV-like canonical form produced by the collector:
  {"introduced": "1.0.0", "fixed": "1.2.3"}          introduced <= v < fixed
  {"introduced": "0", "last_affected": "1.4"}        v <= 1.4
  {"introduced": "0"}                                every version
plus an optional explicit list of affected versions.
"""
from __future__ import annotations

import re
from functools import cmp_to_key

SEMVER_ECOSYSTEMS = {"npm", "crates.io", "go", "github actions", "packagist", "nuget", "rubygems"}
PEP440_ECOSYSTEMS = {"pypi"}

_SEMVER_RE = re.compile(
    r"^v?(?P<major>0|[1-9]\d*)(?:\.(?P<minor>\d+))?(?:\.(?P<patch>\d+))?"
    r"(?:\.(?P<extra>\d+(?:\.\d+)*))?"
    r"(?:-(?P<pre>[0-9A-Za-z.-]+))?(?:\+(?P<build>[0-9A-Za-z.-]+))?$"
)
_PEP440_RE = re.compile(
    r"^v?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-_.]?(?P<pre_l>a|b|c|rc|alpha|beta|pre|preview)[-_.]?(?P<pre_n>\d+)?)?"
    r"(?:(?:-(?P<post_n1>\d+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d+)?))?"
    r"(?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>\d+)?)?"
    r"(?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?$",
    re.IGNORECASE,
)


class VersionError(ValueError):
    pass


def ordering_for(ecosystem: str | None) -> str:
    eco = (ecosystem or "").strip().lower()
    if eco in PEP440_ECOSYSTEMS:
        return "pep440"
    if eco in SEMVER_ECOSYSTEMS:
        return "semver"
    return "generic"


def _semver_key(v: str):
    m = _SEMVER_RE.match(v.strip())
    if not m:
        raise VersionError(f"not a semver version: {v!r}")
    nums = [int(m["major"]), int(m["minor"] or 0), int(m["patch"] or 0)]
    if m["extra"]:
        nums += [int(x) for x in m["extra"].split(".")]
    while len(nums) > 3 and nums[-1] == 0:
        nums.pop()
    pre = m["pre"]
    if pre is None:
        pre_key = (1,)  # a release sorts after any prerelease
    else:
        parts = []
        for ident in pre.split("."):
            parts.append((0, int(ident), "") if ident.isdigit() else (1, 0, ident))
        pre_key = (0, tuple(parts))
    return (tuple(nums), pre_key)


def _pep440_key(v: str):
    m = _PEP440_RE.match(v.strip())
    if not m:
        raise VersionError(f"not a PEP 440 version: {v!r}")
    epoch = int(m["epoch"] or 0)
    release = [int(x) for x in m["release"].split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    pre_l = (m["pre_l"] or "").lower()
    pre_map = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}
    has_pre = bool(pre_l)
    post = m["post_n1"] or m["post_n2"] or ("0" if m["post_l"] else None)
    dev = m["dev_n"] or ("0" if m["dev_l"] else None)
    # Ordering: X.devN < X.aN < X.bN < X.rcN < X < X.postN
    if has_pre:
        pre_key = (1, pre_map[pre_l], int(m["pre_n"] or 0))
    elif dev is not None and post is None:
        pre_key = (0, 0, 0)  # bare dev release sorts before pre-releases
    else:
        pre_key = (2, 0, 0)
    post_key = (1, int(post)) if post is not None else (0, 0)
    dev_key = (0, int(dev)) if dev is not None else (1, 0)
    return (epoch, tuple(release), pre_key, post_key, dev_key)


def _generic_key(v: str):
    s = v.strip()
    if s.lower().startswith("v") and len(s) > 1 and s[1].isdigit():
        s = s[1:]
    if not s or not s[0].isdigit():
        raise VersionError(f"not a version: {v!r}")
    parts = []
    for tok in re.split(r"[.\-_+ ]", s):
        if not tok:
            continue
        m = re.match(r"^(\d+)(.*)$", tok)
        if m:
            parts.append((1, int(m.group(1)), m.group(2)))
        else:
            parts.append((0, 0, tok))
    while len(parts) > 1 and parts[-1] == (1, 0, ""):
        parts.pop()
    return tuple(parts)


def version_key(ecosystem: str | None, v: str):
    kind = ordering_for(ecosystem)
    if kind == "semver":
        try:
            return ("s", _semver_key(v))
        except VersionError:
            return ("g", _generic_key(v))
    if kind == "pep440":
        return ("p", _pep440_key(v))
    return ("g", _generic_key(v))


def compare(ecosystem: str | None, a: str, b: str) -> int:
    """Return -1/0/1. The sentinel "0" is lower than every version."""
    if a == "0" and b == "0":
        return 0
    if a == "0":
        return -1
    if b == "0":
        return 1
    ka, kb = version_key(ecosystem, a), version_key(ecosystem, b)
    if ka[0] != kb[0]:  # mixed parse paths: fall back to generic ordering
        ka, kb = _generic_key(a), _generic_key(b)
    else:
        ka, kb = ka[1], kb[1]
    return (ka > kb) - (ka < kb)


def sort_versions(ecosystem: str | None, versions):
    return sorted(versions, key=cmp_to_key(lambda a, b: compare(ecosystem, a, b)))


def in_range(ecosystem: str | None, version: str, rng: dict) -> bool:
    intro = rng.get("introduced") or "0"
    if compare(ecosystem, version, intro) < 0:
        return False
    if rng.get("fixed"):
        return compare(ecosystem, version, rng["fixed"]) < 0
    if rng.get("last_affected"):
        return compare(ecosystem, version, rng["last_affected"]) <= 0
    return True


def is_affected(ecosystem: str | None, version: str, ranges=None, versions=None) -> bool:
    """True when `version` falls in any range or matches an explicit version."""
    for v in versions or []:
        try:
            if compare(ecosystem, version, v) == 0:
                return True
        except VersionError:
            if v == version:
                return True
    for rng in ranges or []:
        try:
            if in_range(ecosystem, version, rng):
                return True
        except VersionError:
            continue
    return False


# --------------------------------------------------------------------------
# Converters from source-specific range syntaxes to the canonical form.
# --------------------------------------------------------------------------
_CONSTRAINT_RE = re.compile(r"^(>=|<=|>|<|=|==)?\s*(\S+)$")


def ghsa_range_to_canonical(raw: str, first_patched: str | None = None) -> dict:
    """Convert a GHSA `vulnerable_version_range` (AND of comma-separated
    constraints, e.g. ">= 1.0.0, < 1.2.3") into {"ranges": [...], "versions": [...]}.
    Exclusive lower bounds (">") cannot be expressed exactly and are kept as
    inclusive, which errs toward reporting (never toward silence)."""
    intro, fixed, last, exact = "0", None, None, []
    for part in [p.strip() for p in (raw or "").split(",") if p.strip()]:
        m = _CONSTRAINT_RE.match(part)
        if not m:
            raise VersionError(f"unparseable GHSA constraint: {part!r}")
        op, ver = m.group(1) or "=", m.group(2)
        if op in (">=", ">"):
            intro = ver
        elif op == "<":
            fixed = ver
        elif op == "<=":
            last = ver
        else:
            exact.append(ver)
    if exact and not (fixed or last) and intro == "0":
        return {"ranges": [], "versions": exact}
    rng = {"introduced": intro}
    if fixed:
        rng["fixed"] = fixed
    elif last:
        rng["last_affected"] = last
    elif first_patched:
        rng["fixed"] = first_patched
    return {"ranges": [rng], "versions": exact}


def osv_ranges_to_canonical(osv_ranges) -> tuple[list, list]:
    """Convert OSV `affected[].ranges[]` events into canonical ranges.
    Returns (ranges, unsupported_types). GIT ranges are not version ranges."""
    out, unsupported = [], []
    for r in osv_ranges or []:
        rtype = r.get("type")
        if rtype not in ("SEMVER", "ECOSYSTEM"):
            unsupported.append(rtype or "?")
            continue
        current = None
        for ev in r.get("events", []):
            if "introduced" in ev:
                if current:
                    out.append(current)
                current = {"introduced": ev["introduced"]}
            elif "fixed" in ev and current is not None:
                current["fixed"] = ev["fixed"]
                out.append(current)
                current = None
            elif "last_affected" in ev and current is not None:
                current["last_affected"] = ev["last_affected"]
                out.append(current)
                current = None
            elif "limit" in ev and current is not None:
                current["fixed"] = ev["limit"]
                out.append(current)
                current = None
        if current:
            out.append(current)
    return out, unsupported


# Node.js style ranges used by nodejs/security-wg ("22.x || ^24.1.0").
def _node_comparator_ranges(term: str) -> list[dict]:
    term = term.strip()
    if not term:
        return []
    if term.startswith("^"):
        base = term[1:]
        major = int(base.split(".")[0])
        return [{"introduced": base, "fixed": f"{major + 1}.0.0"}]
    if term.startswith("~"):
        base = term[1:]
        parts = (base.split(".") + ["0", "0"])[:3]
        return [{"introduced": base, "fixed": f"{parts[0]}.{int(parts[1]) + 1}.0"}]
    m = re.match(r"^(\d+)\.x$|^(\d+)\.(\d+)\.x$", term)
    if m:
        if m.group(1):
            major = int(m.group(1))
            return [{"introduced": f"{major}.0.0", "fixed": f"{major + 1}.0.0"}]
        major, minor = int(m.group(2)), int(m.group(3))
        return [{"introduced": f"{major}.{minor}.0", "fixed": f"{major}.{minor + 1}.0"}]
    lo, hi = "0", None
    for c in term.split():
        mm = _CONSTRAINT_RE.match(c)
        if not mm:
            raise VersionError(f"unparseable node range: {term!r}")
        op, ver = mm.group(1) or "=", mm.group(2)
        if op in (">=", ">"):
            lo = ver
        elif op == "<":
            hi = ver
        elif op == "<=":
            return [{"introduced": lo, "last_affected": ver}]
        else:
            return [{"introduced": ver, "last_affected": ver}]
    rng = {"introduced": lo}
    if hi:
        rng["fixed"] = hi
    return [rng]


def node_range_to_canonical(raw: str) -> list[dict]:
    out = []
    for term in (raw or "").split("||"):
        out.extend(_node_comparator_ranges(term))
    return out
