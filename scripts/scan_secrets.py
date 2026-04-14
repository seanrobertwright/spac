#!/usr/bin/env python3
"""
spac — Secret Protection Against Commits.

PreToolUse hook for Bash. Intercepts `git commit` and `git push` commands,
scans the content that would be committed/pushed for secrets, and blocks
the operation if any are found unless ALLOW_SECRET_COMMIT=1 is set.

Exit codes:
  0  -> allow
  2  -> block (stderr shown to Claude as tool-use feedback)
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from typing import Iterable


# ---------- Secret patterns ----------

HIGH_CONFIDENCE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key ID",       re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("AWS Secret Access Key",   re.compile(r"(?i)aws(.{0,20})?(secret|access)?(.{0,20})?['\"][0-9a-zA-Z/+]{40}['\"]")),
    ("GitHub Token",            re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{82}\b")),
    ("OpenAI API Key",          re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("Anthropic API Key",       re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("Google API Key",          re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack Token",             re.compile(r"\bxox[abpr]-[0-9]{10,}-[0-9]{10,}-[A-Za-z0-9]{20,}\b")),
    ("Slack Webhook",           re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+")),
    ("Stripe Secret Key",       re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")),
    ("Private Key Block",       re.compile(r"-----BEGIN (?:RSA|OPENSSH|DSA|EC|PGP|ENCRYPTED)? ?PRIVATE KEY-----")),
    ("JWT",                     re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
]

# Keyword-based patterns: KEY=VALUE where VALUE looks secret-ish.
KEYWORD_RE = re.compile(
    r"(?i)"
    r"\b(?P<key>api[_-]?key|auth[_-]?token|auth|access[_-]?token|secret|"
    r"password|passwd|pwd|token|bearer|client[_-]?secret|"
    r"private[_-]?key|credential)s?\b"
    r"\s*[:=]\s*"
    r"['\"]?(?P<val>[A-Za-z0-9_\-./+=]{12,})['\"]?"
)

# Values considered placeholders — ignore.
PLACEHOLDER_RE = re.compile(
    r"(?i)^(your[_-]?|my[_-]?|example|placeholder|dummy|fake|test|xxx+|<.*>|\$\{.*\}|changeme|none|null|true|false|undefined)"
)


def scan_text(text: str) -> list[tuple[str, str]]:
    """Return list of (rule_name, matched_snippet)."""
    findings: list[tuple[str, str]] = []

    for name, pat in HIGH_CONFIDENCE_PATTERNS:
        for m in pat.finditer(text):
            snippet = m.group(0)
            findings.append((name, _truncate(snippet)))

    for m in KEYWORD_RE.finditer(text):
        val = m.group("val")
        if PLACEHOLDER_RE.match(val):
            continue
        # Skip obviously low-entropy / repetitive values
        if len(set(val)) < 5:
            continue
        key = m.group("key")
        findings.append((f"Suspicious {key}= assignment", _truncate(m.group(0))))

    return findings


def _truncate(s: str, n: int = 80) -> str:
    s = s.replace("\n", " ")
    return s if len(s) <= n else s[:n] + "…"


# ---------- Git helpers ----------

def run_git(args: list[str], cwd: str | None = None) -> str:
    try:
        out = subprocess.run(
            ["git", *args],
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=15,
        )
        return out.stdout if out.returncode == 0 else ""
    except Exception:
        return ""


def get_staged_diff(cwd: str | None) -> str:
    return run_git(["diff", "--cached", "--no-color", "--unified=0"], cwd=cwd)


def get_push_diff(cwd: str | None, remote: str, branch: str | None) -> str:
    # Figure out what would be pushed: local..remote
    if not branch:
        branch = run_git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=cwd).strip() or "HEAD"
    ref = f"{remote}/{branch}"
    # Check remote ref exists
    exists = run_git(["rev-parse", "--verify", "--quiet", ref], cwd=cwd).strip()
    if exists:
        return run_git(["log", f"{ref}..HEAD", "-p", "--no-color"], cwd=cwd)
    # New branch — scan all commits on branch
    return run_git(["log", "HEAD", "-p", "--no-color", "--max-count=50"], cwd=cwd)


# ---------- Command classification ----------

GIT_COMMIT_RE = re.compile(r"(?:^|[\s;&|`(])git\s+(?:-[^\s]+\s+)*commit\b")
GIT_PUSH_RE   = re.compile(r"(?:^|[\s;&|`(])git\s+(?:-[^\s]+\s+)*push\b")


def classify(cmd: str) -> str | None:
    if GIT_COMMIT_RE.search(cmd):
        return "commit"
    if GIT_PUSH_RE.search(cmd):
        return "push"
    return None


def parse_push_target(cmd: str) -> tuple[str, str | None]:
    """Extract (remote, branch) from a `git push` command. Defaults to origin/current."""
    # Strip everything up through `push`
    m = re.search(r"git\s+(?:-[^\s]+\s+)*push\b(.*)", cmd)
    tail = m.group(1).strip() if m else ""
    # Drop flags
    tokens = [t for t in tail.split() if not t.startswith("-")]
    remote = tokens[0] if len(tokens) >= 1 else "origin"
    branch = tokens[1] if len(tokens) >= 2 else None
    return remote, branch


# ---------- Main ----------

def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        return 0  # fail-open on malformed input

    tool = payload.get("tool_name") or payload.get("tool") or ""
    if tool != "Bash":
        return 0

    tool_input = payload.get("tool_input") or {}
    cmd = tool_input.get("command") or ""
    cwd = payload.get("cwd") or tool_input.get("cwd") or None

    kind = classify(cmd)
    if kind is None:
        return 0

    # Bypass
    if os.environ.get("ALLOW_SECRET_COMMIT") == "1":
        print("spac: ALLOW_SECRET_COMMIT=1 set — skipping secret scan.", file=sys.stderr)
        return 0

    if kind == "commit":
        content = get_staged_diff(cwd)
        scope = "staged changes"
    else:
        remote, branch = parse_push_target(cmd)
        content = get_push_diff(cwd, remote, branch)
        scope = f"commits to be pushed to {remote}" + (f"/{branch}" if branch else "")

    if not content.strip():
        return 0  # nothing to scan

    findings = scan_text(content)
    if not findings:
        return 0

    # Dedupe
    seen = set()
    uniq: list[tuple[str, str]] = []
    for f in findings:
        if f not in seen:
            seen.add(f)
            uniq.append(f)

    lines = [
        f"spac: BLOCKED `git {kind}` — potential secrets detected in {scope}.",
        "",
        "Findings:",
    ]
    for name, snippet in uniq[:25]:
        lines.append(f"  - {name}: {snippet}")
    if len(uniq) > 25:
        lines.append(f"  …and {len(uniq) - 25} more.")
    lines += [
        "",
        "ACTION REQUIRED: Ask the user to confirm whether these are real secrets.",
        "  - If FALSE POSITIVE or intentional: re-run the command with ALLOW_SECRET_COMMIT=1",
        "    e.g.  ALLOW_SECRET_COMMIT=1 git " + kind + " ...",
        "  - If REAL: remove the secret, rotate it, and amend/reset before retrying.",
        "DO NOT bypass without explicit user yes/no confirmation.",
    ]
    print("\n".join(lines), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
