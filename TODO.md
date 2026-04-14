# spac — improvement backlog

Legend: `[ ]` todo · `[~]` in progress · `[x]` done

## High value
- [x] **1. Allowlist / `.spacignore`** — suppress known false positives without disabling scans.
- [x] **2. Entropy check** — Shannon ≥ 3.5 bits/char required for keyword-assignment values; filters paths, English snippets, repeated patterns.
- [x] **3. Scan the commit message** — parse `-m "..."` and `-F file` from the command; people paste tokens there.
- [x] **4. Gate `git commit -a` / `-am`** — fall back to `git diff HEAD` when `-a`/`-am`/`--all` is present.
- [ ] 5. Per-session bypass memory — on user-confirmed false positive, stash hash in `.git/spac-allow` so the same finding doesn't block repeatedly.

## Medium value
- [ ] 6. PostToolUse hook on `git commit` — if a real secret landed, print rotation guidance + `git reset --soft HEAD~1` recipe.
- [ ] 7. Pre-push force-push safety — if the remote ref exists but local has rewritten history, scan the full rewritten range.
- [ ] 8. Structured JSON output via `{"decision":"block","reason":"..."}` on stdout (newer hook protocol).
- [x] **9. Expanded pattern set** — Azure Storage/AD, GCP service-account+OAuth, Twilio, SendGrid, Mailgun, Mailchimp, npm, HuggingFace, Vercel, Cloudflare (token + global key), DigitalOcean, Stripe restricted, Square, PyPI, Postman.
- [x] **10. Secrets-file presence guard** — block if staged paths include `.env`, `id_rsa`, `*.pem`, `credentials.json`, `serviceAccount*.json`, etc.

## Low value / polish
- [ ] 11. Config via `${CLAUDE_PLUGIN_ROOT}/spac.config.json` — tunable thresholds, custom patterns, disabled rules.
- [ ] 12. Quiet mode (`SPAC_LOG=quiet`) — suppress banner when no findings.
- [x] **13. Unit tests** (`tests/test_scan.py`) — 25 tests covering patterns, allowlist, `-a` detection, file-type classifier, Write/Edit handler, commit-message extraction.
- [ ] 14. Self-exclusion — skip blobs under the plugin's own directory to avoid self-match if patterns grow.
- [x] **15. Cross-tool coverage** — `Write`/`Edit`/`NotebookEdit` scan both path (secret-file globs) and content; `.spacignore` self-exempt.
