# spac — improvement backlog

Legend: `[ ]` todo · `[~]` in progress · `[x]` done

## High value
- [x] **1. Allowlist / `.spacignore`** — suppress known false positives without disabling scans.
- [x] **2. Entropy check** — Shannon ≥ 3.5 bits/char required for keyword-assignment values; filters paths, English snippets, repeated patterns.
- [x] **3. Scan the commit message** — parse `-m "..."` and `-F file` from the command; people paste tokens there.
- [x] **4. Gate `git commit -a` / `-am`** — fall back to `git diff HEAD` when `-a`/`-am`/`--all` is present.
- [x] **5. Per-session bypass memory** — `SPAC_REMEMBER=1` paired with `ALLOW_SECRET_COMMIT=1` stores finding hashes in `.git/spac-allow`; those findings are auto-suppressed thereafter.

## Medium value
- [x] **6. Rotation guidance** — printed on every bypass and in block messages (revoke → reset --soft → remove → re-commit → purge-history-if-public).
- [x] **7. Force-push safety** — detect `-f`/`--force`/`--force-with-lease`/clustered flags; scan `merge-base(ref,HEAD)..HEAD` so rewritten commits are included.
- [x] **8. Structured JSON decision** — emits `hookSpecificOutput.permissionDecision=deny` on stdout; exit 2 + stderr text kept for compatibility.
- [x] **9. Expanded pattern set** — Azure Storage/AD, GCP service-account+OAuth, Twilio, SendGrid, Mailgun, Mailchimp, npm, HuggingFace, Vercel, Cloudflare (token + global key), DigitalOcean, Stripe restricted, Square, PyPI, Postman.
- [x] **10. Secrets-file presence guard** — block if staged paths include `.env`, `id_rsa`, `*.pem`, `credentials.json`, `serviceAccount*.json`, etc.

## Low value / polish
- [x] **11. Config file** — `${CLAUDE_PLUGIN_ROOT}/spac.config.json` supports `min_entropy`, `disabled_rules`, `custom_patterns`.
- [x] **12. Quiet mode** — `SPAC_LOG=quiet` suppresses the bypass banner.
- [x] **13. Unit tests** (`tests/test_scan.py`) — 25 tests covering patterns, allowlist, `-a` detection, file-type classifier, Write/Edit handler, commit-message extraction.
- [x] **14. Self-exclusion** — `Write`/`Edit` to paths under `CLAUDE_PLUGIN_ROOT` skip content scan (file-type check still applies).
- [x] **15. Cross-tool coverage** — `Write`/`Edit`/`NotebookEdit` scan both path (secret-file globs) and content; `.spacignore` self-exempt.
