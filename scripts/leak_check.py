#!/usr/bin/env python3
"""Scan files for personal / internal details before they are committed.

Two rule sets:
  1. Built-in generic patterns (no personal data in this file): home
     directory paths, email addresses, tailnet hostnames, RFC 6598 shared
     address space (CGNAT, used by tailnets), private keys and common token formats.
  2. A private denylist kept OUTSIDE the repository, one term per line
     (case-insensitive substring match; lines starting with # are comments).
     Default location: ~/.config/security-checker/denylist.txt
     Override with --denylist PATH or SECURITY_CHECKER_DENYLIST.
     The denylist file is never created or filled by this script.

Hits are reported as file:line:rule. Denylist hits print the rule number only,
never the term, so CI logs do not leak the list itself.

Exit codes: 0 clean, 1 findings, 2 configuration error (e.g. missing denylist
without --no-denylist).

A line can be exempted with the marker  leak-check: ignore-line
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import re
import subprocess
import sys

DEFAULT_DENYLIST = os.path.join("~", ".config", "security-checker", "denylist.txt")
SKIP_DIRS = {".git", "cache", "dist", "reports", "__pycache__", ".venv", "node_modules"}
MAX_FILE = 5 * 1024 * 1024
IGNORE_MARK = "leak-check: " + "ignore-line"

ALLOWED_EMAIL_DOMAINS = {"example.com", "example.org", "example.net", "users.noreply.github.com"}
ALLOWED_EMAILS: set[str] = set()

RULES = [
    ("home-path-mac", re.compile(r"/Users/(?!Shared\b)[A-Za-z0-9._-]+")),
    ("home-path-linux", re.compile(r"/home/(?!runner\b)[A-Za-z0-9._-]+")),
    ("home-path-windows", re.compile(r"[A-Za-z]:\\\\?Users\\\\?[A-Za-z0-9._-]+", re.IGNORECASE)),
    ("tailnet-host", re.compile(r"\b[A-Za-z0-9-]+\.[A-Za-z0-9-]+\.ts\.net\b", re.IGNORECASE)),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}\b")),
]
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])")
CGNAT = ipaddress.ip_network((0x64400000, 10))  # RFC 6598 shared address space


def load_denylist(path):
    terms = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            t = line.strip()
            if t and not t.startswith("#"):
                terms.append(t.lower())
    return terms


def list_files(root):
    try:
        out = subprocess.run(["git", "-C", root, "ls-files", "-co", "--exclude-standard", "-z"],
                             capture_output=True, timeout=30, check=True).stdout
        files = [os.path.join(root, p) for p in out.decode().split("\0") if p]
        if files:
            return files
    except (OSError, subprocess.SubprocessError):
        pass
    files = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        files += [os.path.join(dp, f) for f in fns]
    return files


def scan_text(text, denylist):
    hits = []
    for n, line in enumerate(text.splitlines(), 1):
        if IGNORE_MARK in line:
            continue
        for rule, rx in RULES:
            if rx.search(line):
                hits.append((n, rule))
        for m in EMAIL_RE.finditer(line):
            email = m.group(0).lower()
            domain = email.split("@", 1)[1]
            if email not in ALLOWED_EMAILS and domain not in ALLOWED_EMAIL_DOMAINS:
                hits.append((n, "email"))
        for m in IPV4_RE.finditer(line):
            try:
                if ipaddress.ip_address(m.group(1)) in CGNAT:
                    hits.append((n, "cgnat-ip"))
            except ValueError:
                pass
        low = line.lower()
        for i, term in enumerate(denylist, 1):
            if term in low:
                hits.append((n, f"denylist#{i}"))
    return hits


def scan_paths(paths, denylist, root="."):
    findings = []
    for p in paths:
        if any(part in SKIP_DIRS for part in p.split(os.sep)):
            continue
        try:
            if os.path.getsize(p) > MAX_FILE:
                continue
            with open(p, "rb") as f:
                data = f.read()
        except OSError:
            continue
        if b"\0" in data[:8192]:
            continue  # binary
        for n, rule in scan_text(data.decode("utf-8", "replace"), denylist):
            findings.append((p, n, rule))
        # file names count too (relative to the scanned root)
        for n, rule in scan_text(os.path.relpath(p, root), denylist):
            findings.append((p, 0, rule + "(path)"))
    return findings


def scan_staged(root, denylist):
    """Scan the staged (index) version of added/modified files."""
    out = subprocess.run(["git", "-C", root, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"],
                         capture_output=True, timeout=30, check=True).stdout
    findings, names = [], [p for p in out.decode().split("\0") if p]
    for name in names:
        blob = subprocess.run(["git", "-C", root, "show", f":{name}"], capture_output=True, timeout=30).stdout
        if len(blob) > MAX_FILE or b"\0" in blob[:8192]:
            continue
        for n, rule in scan_text(blob.decode("utf-8", "replace"), denylist):
            findings.append((os.path.join(root, name), n, rule))
        for n, rule in scan_text(name, denylist):
            findings.append((os.path.join(root, name), 0, rule + "(path)"))
    return names, findings


def main(argv=None):
    ap = argparse.ArgumentParser(description="Scan for personal/internal details before committing.")
    ap.add_argument("paths", nargs="*", help="files to scan (default: every tracked/untracked file in --root)")
    ap.add_argument("--root", default=".")
    ap.add_argument("--denylist", default=os.environ.get("SECURITY_CHECKER_DENYLIST", DEFAULT_DENYLIST))
    ap.add_argument("--no-denylist", action="store_true", help="built-in rules only (e.g. CI without the secret)")
    ap.add_argument("--staged", action="store_true", help="scan staged content only (pre-commit)")
    a = ap.parse_args(argv)
    denylist = []
    if not a.no_denylist:
        path = os.path.expanduser(a.denylist)
        if not os.path.isfile(path):
            print(f"denylist not found at {a.denylist}. Create it (outside the repo) or pass --no-denylist.",
                  file=sys.stderr)
            return 2
        denylist = load_denylist(path)
    root = os.path.abspath(a.root)
    if a.staged:
        paths, findings = scan_staged(root, denylist)
    else:
        paths = [os.path.abspath(p) for p in a.paths] if a.paths else list_files(root)
        findings = scan_paths(paths, denylist, root)
    for p, n, rule in findings:
        rel = os.path.relpath(p, root)
        print(f"{rel}:{n}: {rule}")
    print(f"leak_check: {len(paths)} files, {len(findings)} findings, denylist terms: {len(denylist)}",
          file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
