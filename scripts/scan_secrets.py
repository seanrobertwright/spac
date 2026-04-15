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

import fnmatch
import hashlib
import json
import math
import os
import re
import shlex
import subprocess
import sys
from collections import Counter


# ---------- Secret patterns ----------

HIGH_CONFIDENCE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key ID",       re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("AWS Secret Access Key",   re.compile(r"(?i)aws(.{0,20})?(secret|access)?(.{0,20})?['\"][0-9a-zA-Z/+]{40}['\"]")),
    ("GitHub Token",            re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{70,100}\b")),
    ("OpenAI API Key",          re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("Anthropic API Key",       re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("Google API Key",          re.compile(r"\bAIza[0-9A-Za-z_\-]{35,40}\b")),
    ("Slack Token",             re.compile(r"\bxox[abpr]-[0-9]{10,}-[0-9]{10,}-[A-Za-z0-9]{20,}\b")),
    ("Slack Webhook",           re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+")),
    ("Stripe Secret Key",       re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")),
    ("Private Key Block",       re.compile(r"-----BEGIN (?:RSA|OPENSSH|DSA|EC|PGP|ENCRYPTED)? ?PRIVATE KEY-----")),
    ("JWT",                     re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),

    # --- Additional providers (#9) ---
    ("Azure Storage Account Key",  re.compile(r"AccountKey=[A-Za-z0-9+/=]{80,100}")),
    ("Azure AD Client Secret",     re.compile(r"(?i)azure[_-]?(?:ad[_-]?)?client[_-]?secret\s*[:=]\s*['\"]?[A-Za-z0-9~._\-]{34,}['\"]?")),
    ("GCP Service Account Key",    re.compile(r'"type"\s*:\s*"service_account"')),
    ("GCP OAuth Token",            re.compile(r"\bya29\.[A-Za-z0-9_\-]{20,}\b")),
    ("Twilio Account SID",         re.compile(r"\bAC[a-f0-9]{32}\b")),
    ("Twilio Auth Token (SK)",     re.compile(r"\bSK[a-f0-9]{32}\b")),
    ("SendGrid API Key",           re.compile(r"\bSG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\b")),
    ("Mailgun API Key",            re.compile(r"\bkey-[a-f0-9]{32}\b")),
    ("Mailchimp API Key",          re.compile(r"\b[0-9a-f]{32}-us[0-9]{1,2}\b")),
    ("npm Token",                  re.compile(r"\bnpm_[A-Za-z0-9]{36,}\b")),
    ("HuggingFace Token",          re.compile(r"\bhf_[A-Za-z0-9]{34,}\b")),
    ("Vercel Token",               re.compile(r"(?i)vercel[_-]?token\s*[:=]\s*['\"]?[A-Za-z0-9]{24,}['\"]?")),
    ("Cloudflare API Token",       re.compile(r"(?i)cloudflare[_-]?(?:api[_-]?)?token\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{40,}['\"]?")),
    ("Cloudflare Global API Key",  re.compile(r"(?i)cloudflare[_-]?(?:global[_-]?)?api[_-]?key\s*[:=]\s*['\"]?[a-f0-9]{37}['\"]?")),
    ("DigitalOcean PAT",           re.compile(r"\bdop_v1_[a-f0-9]{64}\b")),
    ("DigitalOcean OAuth Token",   re.compile(r"\bdo(?:o|r|p)_v1_[a-f0-9]{64}\b")),
    ("Stripe Restricted Key",      re.compile(r"\brk_live_[0-9a-zA-Z]{24,}\b")),
    ("Square Access Token",        re.compile(r"\bsq0atp-[0-9A-Za-z_\-]{22}\b")),
    ("Square OAuth Secret",        re.compile(r"\bsq0csp-[0-9A-Za-z_\-]{43}\b")),
    ("PyPI Upload Token",          re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}\b")),
    ("Postman API Key",            re.compile(r"\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b")),
]

KEYWORD_RE = re.compile(
    r"(?i)"
    r"\b(?P<key>api[_-]?key|auth[_-]?token|auth|access[_-]?token|secret|"
    r"password|passwd|pwd|token|bearer|client[_-]?secret|"
    r"private[_-]?key|credential)s?\b"
    r"\s*[:=]\s*"
    r"['\"]?(?P<val>[A-Za-z0-9_\-./+=]{12,})['\"]?"
)

PLACEHOLDER_RE = re.compile(
    r"(?i)^(your[_-]?|my[_-]?|example|placeholder|dummy|fake|test|xxx+|<.*>|\$\{.*\}|changeme|none|null|true|false|undefined)"
)


# ---------- Entropy (#2) ----------

def shannon_entropy(s: str) -> float:
    """Bits per character. A uniformly random alphanumeric string is ~5.95,
    English prose ~2.5-3.5, a hashed/encoded secret typically >=3.8."""
    if not s:
        return 0.0
    n = len(s)
    return sum(-(c / n) * math.log2(c / n) for c in Counter(s).values())


# Keyword-assignment values below this threshold are considered noise
# (file paths, English snippets, placeholders, repeated patterns).
KEYWORD_MIN_ENTROPY = 3.5


# ---------- Self-exclusion (#14) ----------

PLUGIN_ROOT = os.environ.get("CLAUDE_PLUGIN_ROOT") or os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)


# ---------- Config (#11) ----------

def load_config() -> dict:
    """Read spac.config.json from CLAUDE_PLUGIN_ROOT. Supported keys:
      min_entropy:      float (default 3.5)
      disabled_rules:   list[str] — pattern names to skip
      custom_patterns:  list[{name, regex}]
    Unknown keys are ignored. Invalid file -> empty config."""
    path = os.path.join(PLUGIN_ROOT, "spac.config.json")
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def apply_config(cfg: dict) -> tuple[list[tuple[str, re.Pattern[str]]], float]:
    disabled = set(cfg.get("disabled_rules") or [])
    patterns = [p for p in HIGH_CONFIDENCE_PATTERNS if p[0] not in disabled]
    for custom in cfg.get("custom_patterns") or []:
        try:
            patterns.append((custom["name"], re.compile(custom["regex"])))
        except (KeyError, re.error):
            continue
    min_ent = float(cfg.get("min_entropy", KEYWORD_MIN_ENTROPY))
    return patterns, min_ent


def is_self_path(path: str) -> bool:
    """True if `path` is under spac's own plugin directory. Normalized to
    forward slashes so Windows paths compare cleanly."""
    if not path:
        return False
    norm = os.path.normpath(path).replace("\\", "/")
    root = os.path.normpath(PLUGIN_ROOT).replace("\\", "/")
    return norm == root or norm.startswith(root + "/")

# ---------- Secrets-file detector (#10) ----------

# Filenames/globs that should essentially never be committed.
SECRET_FILE_GLOBS: list[tuple[str, str]] = [
    ("dotenv file",           ".env"),
    ("dotenv variant",        ".env.*"),
    ("private key (PEM)",     "*.pem"),
    ("private key (generic)", "*.key"),
    ("PKCS#12 archive",       "*.pfx"),
    ("PKCS#12 archive",       "*.p12"),
    ("PuTTY private key",     "*.ppk"),
    ("KeePass database",      "*.kdbx"),
    ("OpenSSH private key",   "id_rsa"),
    ("OpenSSH private key",   "id_dsa"),
    ("OpenSSH private key",   "id_ecdsa"),
    ("OpenSSH private key",   "id_ed25519"),
    ("GCP service account",   "service-account*.json"),
    ("GCP service account",   "serviceAccount*.json"),
    ("Generic credentials",   "credentials.json"),
    ("Generic secrets file",  "secrets.json"),
    ("Generic secrets file",  "secrets.yaml"),
    ("Generic secrets file",  "secrets.yml"),
]

# Whitelist suffixes that are obviously examples.
SECRET_FILE_IGNORE_SUFFIXES = (".example", ".sample", ".template", ".dist")


def classify_secret_file(path: str) -> str | None:
    name = path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    low = name.lower()
    if any(low.endswith(sfx) for sfx in SECRET_FILE_IGNORE_SUFFIXES):
        return None
    # Also allow e.g. ".env.example"
    for sfx in SECRET_FILE_IGNORE_SUFFIXES:
        if sfx.lstrip(".") in low.split("."):
            return None
    for label, glob in SECRET_FILE_GLOBS:
        if fnmatch.fnmatchcase(name, glob):
            return label
    return None


# ---------- Allowlist (#1) ----------

def load_allowlist(cwd: str | None) -> list[str]:
    """Read `.spacignore` from repo root or cwd. Each non-comment line is a
    literal substring; any finding snippet containing it is suppressed."""
    candidates = []
    if cwd:
        candidates.append(os.path.join(cwd, ".spacignore"))
    top = run_git(["rev-parse", "--show-toplevel"], cwd=cwd).strip()
    if top:
        candidates.append(os.path.join(top, ".spacignore"))
    rules: list[str] = []
    seen_files: set[str] = set()
    for path in candidates:
        if not path or path in seen_files:
            continue
        seen_files.add(path)
        try:
            with open(path, "r", encoding="utf-8") as f:
                for raw in f:
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    rules.append(line)
        except OSError:
            continue
    return rules


def is_allowlisted(snippet: str, rules: list[str]) -> bool:
    return any(r in snippet for r in rules)


# ---------- Per-session bypass memory (#5) ----------

def _spac_allow_path(cwd: str | None) -> str | None:
    top = run_git(["rev-parse", "--show-toplevel"], cwd=cwd).strip()
    if not top:
        return None
    git_dir = run_git(["rev-parse", "--git-dir"], cwd=cwd).strip()
    if not git_dir:
        return None
    if not os.path.isabs(git_dir):
        git_dir = os.path.join(top, git_dir)
    return os.path.join(git_dir, "spac-allow")


def _finding_hash(name: str, snippet: str) -> str:
    return hashlib.sha256(f"{name}|{snippet}".encode("utf-8")).hexdigest()[:16]


def load_remembered_hashes(cwd: str | None) -> set[str]:
    path = _spac_allow_path(cwd)
    if not path:
        return set()
    try:
        with open(path, "r", encoding="utf-8") as f:
            return {ln.strip() for ln in f if ln.strip() and not ln.startswith("#")}
    except OSError:
        return set()


def remember_hashes(cwd: str | None, hashes: list[str]) -> None:
    path = _spac_allow_path(cwd)
    if not path or not hashes:
        return
    existing = load_remembered_hashes(cwd)
    new = [h for h in hashes if h not in existing]
    if not new:
        return
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            for h in new:
                f.write(h + "\n")
    except OSError:
        pass


# ---------- Scan ----------

def scan_text(
    text: str,
    allowlist: list[str] | None = None,
    patterns: list[tuple[str, re.Pattern[str]]] | None = None,
    min_entropy: float = KEYWORD_MIN_ENTROPY,
) -> list[tuple[str, str]]:
    allowlist = allowlist or []
    if patterns is None:
        patterns = HIGH_CONFIDENCE_PATTERNS
    findings: list[tuple[str, str]] = []

    for name, pat in patterns:
        for m in pat.finditer(text):
            snippet = m.group(0)
            if is_allowlisted(snippet, allowlist):
                continue
            findings.append((name, _truncate(snippet)))

    for m in KEYWORD_RE.finditer(text):
        val = m.group("val")
        if PLACEHOLDER_RE.match(val):
            continue
        if len(set(val)) < 5:
            continue
        # Entropy filter (#2): skip low-entropy values like file paths,
        # English sentences, repeated patterns. Real secrets are ~random.
        if shannon_entropy(val) < min_entropy:
            continue
        full = m.group(0)
        if is_allowlisted(full, allowlist) or is_allowlisted(val, allowlist):
            continue
        key = m.group("key")
        findings.append((f"Suspicious {key}= assignment", _truncate(full)))

    return findings


def _truncate(s: str, n: int = 80) -> str:
    s = s.replace("\n", " ")
    return s if len(s) <= n else s[:n] + "…"


# ---------- Block output (#8) ----------

def emit_block(reason_summary: str, text_body: str) -> int:
    """Emit a PreToolUse block via the structured decision protocol
    (JSON on stdout) and also write a human-readable message to stderr
    for backwards compatibility. Returns 2 so exit-code-only consumers
    still see a block."""
    decision = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason_summary,
        }
    }
    try:
        sys.stdout.write(json.dumps(decision))
        sys.stdout.flush()
    except Exception:
        pass
    print(text_body, file=sys.stderr)
    return 2


ROTATION_HINT = (
    "If the secret is REAL, rotate it now:\n"
    "  1. Revoke/rotate the credential in the issuing provider.\n"
    "  2. Undo the local change:\n"
    "       git reset --soft HEAD~1          # if already committed\n"
    "       git restore --staged <file>      # if only staged\n"
    "  3. Remove the secret from the file, re-stage, re-commit.\n"
    "  4. If already pushed: force-push after rotation AND purge history"
    " (git filter-repo / BFG) if the repo is public."
)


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


def get_staged_files(cwd: str | None) -> list[str]:
    out = run_git(["diff", "--cached", "--name-only", "--diff-filter=ACMR"], cwd=cwd)
    return [p for p in out.splitlines() if p.strip()]


def get_worktree_diff(cwd: str | None) -> str:
    """Diff of HEAD vs worktree — what `git commit -a` would actually record
    (tracked files only; matches git commit -a semantics)."""
    return run_git(["diff", "HEAD", "--no-color", "--unified=0"], cwd=cwd)


def get_worktree_files(cwd: str | None) -> list[str]:
    out = run_git(["diff", "HEAD", "--name-only", "--diff-filter=ACMR"], cwd=cwd)
    return [p for p in out.splitlines() if p.strip()]


def _push_range(cwd: str | None, remote: str, branch: str | None, force: bool) -> tuple[str, bool]:
    """Return (git-log range, is_unbounded). For force-pushes, use the
    merge-base so rewritten commits are included; for normal pushes use
    `<ref>..HEAD`. If the remote ref is absent, fall back to HEAD (bounded
    to 50 for sanity)."""
    if not branch:
        branch = run_git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=cwd).strip() or "HEAD"
    ref = f"{remote}/{branch}"
    exists = run_git(["rev-parse", "--verify", "--quiet", ref], cwd=cwd).strip()
    if not exists:
        return "HEAD", True
    if force:
        base = run_git(["merge-base", ref, "HEAD"], cwd=cwd).strip()
        # If no merge-base (fully disjoint), scan everything on HEAD side.
        return (f"{base}..HEAD" if base else "HEAD"), (not base)
    return f"{ref}..HEAD", False


def get_push_diff(cwd: str | None, remote: str, branch: str | None, force: bool = False) -> str:
    rng, unbounded = _push_range(cwd, remote, branch, force)
    extra = ["--max-count=50"] if unbounded else []
    return run_git(["log", rng, "-p", "--no-color", *extra], cwd=cwd)


def get_push_files(cwd: str | None, remote: str, branch: str | None, force: bool = False) -> list[str]:
    rng, unbounded = _push_range(cwd, remote, branch, force)
    extra = ["--max-count=50"] if unbounded else []
    out = run_git(["log", rng, "--name-only", "--pretty=format:", "--no-color", *extra], cwd=cwd)
    return sorted({p for p in out.splitlines() if p.strip()})


def _get_push_content_and_files(
    cwd: str | None, remote: str, branch: str | None, force: bool
) -> tuple[str, list[str]]:
    """Compute push range once and return both diff content and file list."""
    rng, unbounded = _push_range(cwd, remote, branch, force)
    extra = ["--max-count=50"] if unbounded else []
    content = run_git(["log", rng, "-p", "--no-color", *extra], cwd=cwd)
    out = run_git(["log", rng, "--name-only", "--pretty=format:", "--no-color", *extra], cwd=cwd)
    files = sorted({p for p in out.splitlines() if p.strip()})
    return content, files


def _split_cmd(cmd: str) -> list[str]:
    try:
        return shlex.split(cmd, posix=True)
    except ValueError:
        return cmd.split()


# ---------- Command classification ----------

GIT_COMMIT_RE = re.compile(r"(?:^|[\s;&|`(])git\s+(?:-[^\s]+\s+)*commit\b")
GIT_PUSH_RE   = re.compile(r"(?:^|[\s;&|`(])git\s+(?:-[^\s]+\s+)*push\b")


def classify(cmd: str) -> str | None:
    if GIT_COMMIT_RE.search(cmd):
        return "commit"
    if GIT_PUSH_RE.search(cmd):
        return "push"
    return None


def commit_is_all(cmd: str) -> bool:
    """Detect `git commit -a` / `-am` / `--all` — these bypass the index,
    so we need to scan the worktree diff rather than the staged diff."""
    tokens = _split_cmd(cmd)
    # Find the `commit` subcommand and look at flags after it.
    for i, t in enumerate(tokens):
        if t == "commit":
            for u in tokens[i + 1 :]:
                if u == "--":
                    break
                if u == "--all":
                    return True
                # Short-flag cluster like -a, -am, -sam, -avm, etc.
                if u.startswith("-") and not u.startswith("--") and "a" in u[1:]:
                    return True
            return False
    return False


def parse_push_target(cmd: str) -> tuple[str, str | None]:
    m = re.search(r"git\s+(?:-[^\s]+\s+)*push\b(.*)", cmd)
    tail = m.group(1).strip() if m else ""
    tokens = [t for t in tail.split() if not t.startswith("-")]
    remote = tokens[0] if len(tokens) >= 1 else "origin"
    branch = tokens[1] if len(tokens) >= 2 else None
    return remote, branch


def push_is_force(cmd: str) -> bool:
    """Detect -f, --force, --force-with-lease, --force-if-includes on push."""
    tokens = _split_cmd(cmd)
    for i, t in enumerate(tokens):
        if t == "push":
            for u in tokens[i + 1 :]:
                if u == "--":
                    break
                if u == "--force" or u.startswith("--force-"):
                    return True
                if u.startswith("-") and not u.startswith("--") and "f" in u[1:]:
                    return True
            return False
    return False


# ---------- Commit-message extraction (#3) ----------

def extract_commit_message(cmd: str, cwd: str | None) -> str:
    """Pull text from -m/-m= and -F <file> so it gets scanned too."""
    parts: list[str] = []
    tokens = _split_cmd(cmd)
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t in ("-m", "--message"):
            if i + 1 < len(tokens):
                parts.append(tokens[i + 1])
                i += 2
                continue
        elif t.startswith("--message="):
            parts.append(t.split("=", 1)[1])
        elif t.startswith("-m") and len(t) > 2:
            parts.append(t[2:])
        elif t in ("-F", "--file"):
            if i + 1 < len(tokens):
                fpath = tokens[i + 1]
                parts.append(_read_message_file(fpath, cwd))
                i += 2
                continue
        elif t.startswith("--file="):
            parts.append(_read_message_file(t.split("=", 1)[1], cwd))
        i += 1
    return "\n".join(p for p in parts if p)


def _read_message_file(path: str, cwd: str | None) -> str:
    if not os.path.isabs(path) and cwd:
        path = os.path.join(cwd, path)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


# ---------- Write/Edit handler (#15) ----------

def handle_file_tool(tool: str, tool_input: dict, cwd: str | None) -> int:
    path = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
    if tool == "Write":
        content = tool_input.get("content") or ""
    elif tool == "Edit":
        content = tool_input.get("new_string") or ""
    else:  # NotebookEdit
        content = tool_input.get("new_source") or ""

    # Self-exemption: editing the allowlist file itself would be blocked by its
    # own contents. The file is meant to hold secret-shaped strings.
    base = os.path.basename(path)
    if base in (".spacignore",):
        return 0

    # Self-exclusion (#14): spac's own source + tests routinely contain
    # secret-shaped regexes and fixtures. Skip content scan for these, but
    # still check secret-file globs (we still don't want a .env in there).
    skip_content = is_self_path(path)

    allowlist = load_allowlist(cwd)
    patterns, min_ent = apply_config(load_config())

    file_hits: list[tuple[str, str]] = []
    if path:
        label = classify_secret_file(path)
        if label and not is_allowlisted(path, allowlist):
            file_hits.append((label, path))

    findings = (
        scan_text(content, allowlist, patterns=patterns, min_entropy=min_ent)
        if content and not skip_content
        else []
    )

    if not file_hits and not findings:
        return 0

    lines = [
        f"spac: BLOCKED `{tool}` to {path or '<unknown>'} — potential secrets detected.",
        "",
    ]
    if file_hits:
        lines.append("Secret-file target:")
        for label, p in file_hits:
            lines.append(f"  - {label}: {p}")
        lines.append("")
    if findings:
        lines.append("Content findings:")
        for name, snippet in findings[:25]:
            lines.append(f"  - {name}: {snippet}")
        if len(findings) > 25:
            lines.append(f"  …and {len(findings) - 25} more.")
        lines.append("")
    lines += [
        "ACTION REQUIRED: Ask the user to confirm whether these are real secrets.",
        "  - If FALSE POSITIVE or intentional: set ALLOW_SECRET_COMMIT=1 for the session.",
        "  - Or add a stable substring (or path) to .spacignore.",
        "  - If REAL: do not write the secret; use env vars or a secret manager.",
        "DO NOT bypass without explicit user yes/no confirmation.",
    ]
    return emit_block(
        f"spac: blocked `{tool}` — {len(findings)} content finding(s), "
        f"{len(file_hits)} secret-file target(s).",
        "\n".join(lines),
    )


# ---------- Main ----------

def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        return 0

    tool = payload.get("tool_name") or payload.get("tool") or ""
    tool_input = payload.get("tool_input") or {}
    cwd = payload.get("cwd") or tool_input.get("cwd") or None

    if tool in ("Write", "Edit", "NotebookEdit"):
        if os.environ.get("ALLOW_SECRET_COMMIT") == "1":
            return 0
        return handle_file_tool(tool, tool_input, cwd)

    if tool != "Bash":
        return 0

    cmd = tool_input.get("command") or ""

    kind = classify(cmd)
    if kind is None:
        return 0

    bypass = os.environ.get("ALLOW_SECRET_COMMIT") == "1"
    remember = os.environ.get("SPAC_REMEMBER") == "1"
    quiet = os.environ.get("SPAC_LOG", "").lower() == "quiet"

    allowlist = load_allowlist(cwd)
    patterns, min_ent = apply_config(load_config())

    # Collect scannable content + file list.
    if kind == "commit":
        if commit_is_all(cmd):
            content = get_worktree_diff(cwd)
            files = get_worktree_files(cwd)
            scope_base = "tracked-file changes (git commit -a)"
        else:
            content = get_staged_diff(cwd)
            files = get_staged_files(cwd)
            scope_base = "staged changes"
        msg = extract_commit_message(cmd, cwd)
        if msg:
            content += "\n---COMMIT-MESSAGE---\n" + msg
        scope = f"{scope_base} + commit message"
    else:
        remote, branch = parse_push_target(cmd)
        force = push_is_force(cmd)
        content, files = _get_push_content_and_files(cwd, remote, branch, force)
        scope = (
            f"{'FORCE ' if force else ''}commits to be pushed to {remote}"
            + (f"/{branch}" if branch else "")
            + (" (rewritten range: merge-base..HEAD)" if force else "")
        )

    # Secrets-file presence check (#10) — independent of content scan.
    file_hits: list[tuple[str, str]] = []
    for p in files:
        label = classify_secret_file(p)
        if label and not is_allowlisted(p, allowlist):
            file_hits.append((label, p))

    findings = (
        scan_text(content, allowlist, patterns=patterns, min_entropy=min_ent)
        if content.strip()
        else []
    )

    # Per-session bypass memory (#5): hashes previously remembered in
    # .git/spac-allow are suppressed from findings.
    remembered = load_remembered_hashes(cwd)
    if remembered:
        findings = [f for f in findings if _finding_hash(*f) not in remembered]

    if not findings and not file_hits:
        return 0

    uniq = list(dict.fromkeys(findings))

    # Bypass path — allow but optionally remember and always print rotation hint.
    if bypass:
        if remember:
            remember_hashes(cwd, [_finding_hash(*f) for f in uniq])
        if not quiet:
            print(
                f"spac: ALLOW_SECRET_COMMIT=1 — allowing `git {kind}` with "
                f"{len(uniq)} finding(s)"
                + (" (remembered)" if remember else "")
                + ".\n" + ROTATION_HINT,
                file=sys.stderr,
            )
        return 0

    lines = [
        f"spac: BLOCKED `git {kind}` — potential secrets detected in {scope}.",
        "",
    ]

    if file_hits:
        lines.append("Secret files in change set:")
        for label, path in file_hits[:25]:
            lines.append(f"  - {label}: {path}")
        if len(file_hits) > 25:
            lines.append(f"  …and {len(file_hits) - 25} more.")
        lines.append("")

    if uniq:
        lines.append("Content findings:")
        for name, snippet in uniq[:25]:
            lines.append(f"  - {name}: {snippet}")
        if len(uniq) > 25:
            lines.append(f"  …and {len(uniq) - 25} more.")
        lines.append("")

    lines += [
        "ACTION REQUIRED: Ask the user to confirm whether these are real secrets.",
        "  - If FALSE POSITIVE or intentional: re-run with ALLOW_SECRET_COMMIT=1",
        f"    e.g.  ALLOW_SECRET_COMMIT=1 git {kind} ...",
        "    Add SPAC_REMEMBER=1 alongside to remember this finding in"
        " .git/spac-allow so it won't block next time.",
        "  - Or add a stable substring to .spacignore (one per line).",
        "  - If REAL: remove the secret, rotate it, and amend/reset before retrying.",
        "",
        ROTATION_HINT,
        "",
        "DO NOT bypass without explicit user yes/no confirmation.",
    ]
    return emit_block(
        f"spac: blocked `git {kind}` — {len(uniq)} content finding(s), "
        f"{len(file_hits)} secret-file(s).",
        "\n".join(lines),
    )


if __name__ == "__main__":
    sys.exit(main())
