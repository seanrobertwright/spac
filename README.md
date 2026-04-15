![spac](image.png)

# spac — Secret Protection Against Commits

A Claude Code plugin that blocks `git commit`, `git push`, and file writes
that contain API keys, tokens, private keys, and other secrets — before
they leave your machine.

## 1. Purpose

Claude Code agents produce a lot of code fast, and LLMs occasionally
inline real credentials they've seen elsewhere in context. `spac` is a
`PreToolUse` hook that stands between the agent and anything that could
persist a secret. It intercepts:

- `git commit` (including `-a`/`-am`/`--all`, and the `-m`/`-F` message
  text itself)
- `git push` (including `--force` / `--force-with-lease`, scanning the
  full rewritten range against the remote merge-base)
- `Write`, `Edit`, and `NotebookEdit` — scans both the **target path**
  (to catch `.env`, `id_rsa`, `*.pem`, `credentials.json`, etc.) and the
  **new content**.

If a finding looks real, `spac` blocks the operation with structured
JSON (`permissionDecision: "deny"`) plus a human-readable explanation
and rotation guidance. Bypass requires an explicit environment variable,
so agents cannot silently skip the check.

## 2. Installation

### As a Claude Code plugin (recommended)

```bash
# Clone wherever you keep plugins
git clone https://github.com/seanrobertwright/spac.git

# Enable it in ~/.claude/settings.json under "hooks" -> "PreToolUse":
{
  "matcher": "Bash|Write|Edit|NotebookEdit",
  "hooks": [
    {
      "type": "command",
      "command": "python \"/absolute/path/to/spac/scripts/scan_secrets.py\"",
      "timeout": 15
    }
  ]
}
```

Restart Claude Code so the hook config reloads.

### Requirements

- **Python 3.8+** on `PATH` (standard library only — no pip installs).
- **git** on `PATH`.
- Works on Linux, macOS, and Windows (tested on Windows 11 with Git Bash).

### Verify it's wired up

Stage a file that contains a fake AWS key and try to commit:

```bash
echo "AKIA" + "1234567890ABCDEFG1" > /tmp/secret.txt  # fake
git add /tmp/secret.txt
git commit -m "test"
# -> PreToolUse:Bash hook error: spac: BLOCKED `git commit` ...
```

## 3. Tech Stack / Project Layout

**Tech stack:** Python 3 (stdlib only — `re`, `json`, `subprocess`,
`hashlib`, `shlex`, `fnmatch`, `math`). No runtime dependencies.
Integrates with Claude Code's plugin + hook system (`plugin.json`,
`hooks.json`).

```
spac/
├── .claude-plugin/
│   └── plugin.json             # plugin manifest (name, version, author)
├── hooks/
│   └── hooks.json              # PreToolUse matcher: Bash|Write|Edit|NotebookEdit
├── scripts/
│   └── scan_secrets.py         # the scanner (all logic lives here)
├── tests/
│   ├── test_scan.py            # 49 unit tests, run with `python tests/test_scan.py`
│   └── fake_secrets_fixture.txt  # intentionally-fake tokens for scanner tests
├── .spacignore                 # allowlist (one literal substring per line)
├── spac.config.json            # optional — thresholds, disabled rules, custom patterns
├── TODO.md
└── README.md
```

### Module overview (`scripts/scan_secrets.py`)

| Section                 | Purpose                                                                          |
| ----------------------- | -------------------------------------------------------------------------------- |
| `HIGH_CONFIDENCE_PATTERNS` | ~30 provider-specific regexes (AWS, GitHub, OpenAI, Anthropic, Google, Slack, Stripe, Azure, GCP, Twilio, SendGrid, Mailgun, Mailchimp, npm, HuggingFace, Vercel, Cloudflare, DigitalOcean, Square, PyPI, Postman, JWT, PEM blocks) |
| `KEYWORD_RE` + entropy  | Generic `KEY=VALUE` rule, gated by Shannon entropy ≥ 3.5 bits/char               |
| `SECRET_FILE_GLOBS`     | Path-based detection: `.env`, `*.pem`, `id_rsa`, `credentials.json`, etc.        |
| `classify()` / `commit_is_all()` / `push_is_force()` | Git command parsing |
| `load_allowlist()` / `load_remembered_hashes()` | `.spacignore` + `.git/spac-allow`         |
| `load_config()` / `apply_config()` | `spac.config.json` overrides                                  |
| `emit_block()`          | Structured JSON decision on stdout + text on stderr + exit 2                     |

## 4. How to use

### Normal usage — nothing to do

Once installed, `spac` runs transparently on every Bash/Write/Edit tool
call from Claude Code. You'll only notice it when something is blocked.

### When spac blocks a legitimate change

The block message tells you what was found. You have three options:

1. **The finding is a false positive.** Add a stable substring (or file
   path) to `.spacignore`:

   ```
   # .spacignore — one literal substring per line
   AKIAIOSFODNN7EXAMPLE
   docs/examples/fake-jwt.txt
   ```

2. **You need to commit it anyway this one time** (e.g. test fixtures
   you've verified). Re-run with the bypass env var — `spac` always
   asks Claude to get yes/no confirmation from you first:

   ```bash
   ALLOW_SECRET_COMMIT=1 git commit -m "..."
   ```

3. **It's a real secret.** Do NOT bypass. Follow the rotation guidance
   `spac` printed: revoke the credential, `git reset --soft HEAD~1`,
   remove the secret, re-stage, re-commit. If it was already pushed to
   a public repo, also purge history (`git filter-repo` / BFG).

### Remember a bypass (stop it blocking next time)

Add `SPAC_REMEMBER=1` alongside the bypass. `spac` hashes the finding
and writes it to `.git/spac-allow`; that exact finding won't block
again in this repo.

```bash
SPAC_REMEMBER=1 ALLOW_SECRET_COMMIT=1 git commit -m "add test fixture"
```

### Quiet mode

Suppress the bypass banner (useful in scripted flows):

```bash
SPAC_LOG=quiet ALLOW_SECRET_COMMIT=1 git push
```

### Optional `spac.config.json`

Drop a `spac.config.json` at the plugin root to tune behavior:

```json
{
  "min_entropy": 4.0,
  "disabled_rules": ["Slack Webhook"],
  "custom_patterns": [
    { "name": "Corp Internal Token", "regex": "CORP-[A-Z0-9]{24}" }
  ]
}
```

### Running tests

```bash
python tests/test_scan.py
# or
python -m pytest tests/ -q
```

## 5. How to contribute

Contributions are very welcome, especially new provider patterns,
false-positive reports, and platform-specific fixes.

### Workflow

1. Fork the repo and create a topic branch.
2. Make your change in `scripts/scan_secrets.py` (and add a test).
3. `python tests/test_scan.py` — all tests must pass.
4. If adding a new provider pattern, include:
   - The regex (anchored with `\b` where possible)
   - A positive test that asserts detection
   - Optionally, a negative test guarding against obvious false positives
5. Open a PR with a short description and a sample (fake) token that
   exercises the new rule.

### Test fixtures

Never commit a real secret. Use runtime-assembled fake tokens in tests
(see `_inject_tokens()` in `tests/test_scan.py` for Slack/Stripe — both
are synthesized from parts at test time to avoid tripping GitHub's own
push protection).

### Style

- Python stdlib only — keep the scanner dependency-free.
- Patterns live in `HIGH_CONFIDENCE_PATTERNS`. Keep them focused: prefer
  a narrow regex with a distinctive prefix over a broad generic match.
- Favor small, composable functions; the whole scanner is a single file
  on purpose so it's easy to audit.

### Reporting issues

Open a GitHub issue with:
- The Bash/Write command or file content that was (or wasn't) flagged.
- What you expected.
- Your platform (`python --version`, OS, shell).

Do **not** paste real secrets into issues. Replace the bytes in the
middle with `X`s so the pattern prefix/suffix is preserved but the
credential isn't valid.

## 6. License

MIT License

Copyright (c) 2026 Sean Wright

Permission is hereby granted, free of charge, to any person obtaining a
copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be included
in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
