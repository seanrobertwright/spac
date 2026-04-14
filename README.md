# spac — Secret Protection Against Commits

A Claude Code plugin that uses a `PreToolUse` hook on `Bash` to intercept
`git commit` and `git push` commands, scan their content for API keys,
tokens, credentials, and other secrets, and block the operation if any
are found.

## What it scans

- **`git commit`** → scans `git diff --cached` (staged changes).
- **`git push`** → scans the range `<remote>/<branch>..HEAD` (commits that would be pushed). If the remote branch doesn't exist yet, scans the last 50 commits.

## Detection

**High-confidence patterns:** AWS access/secret keys, GitHub tokens (classic, fine-grained, OAuth, server, refresh), OpenAI `sk-…`, Anthropic `sk-ant-…`, Google `AIza…`, Slack tokens and webhooks, Stripe live keys, PEM private key blocks, JWTs.

**Keyword-based:** assignments of the form `KEY=VALUE` or `KEY: VALUE` where the key matches `api_key`, `auth`, `auth_token`, `access_token`, `secret`, `password`, `passwd`, `pwd`, `token`, `bearer`, `client_secret`, `private_key`, `credential` and the value is ≥12 chars, non-placeholder, and has reasonable character diversity.

Obvious placeholders (`YOUR_KEY`, `<token>`, `${VAR}`, `changeme`, etc.) are ignored.

## Bypass

If a finding is a false positive or the commit is intentional, re-run the
command with the environment variable set:

```bash
ALLOW_SECRET_COMMIT=1 git commit -m "..."
ALLOW_SECRET_COMMIT=1 git push
```

When spac blocks, it instructs Claude to ask the user yes/no before
bypassing — the bypass is never automatic.

## Requirements

- `python` on PATH (uses only stdlib).
- `git` on PATH.

## Install

This plugin lives at the repo root (`E:\Projects\spac`). Claude Code
auto-discovers it from `.claude-plugin/plugin.json`.

## Files

```
spac/
├── .claude-plugin/plugin.json
├── hooks/hooks.json           # PreToolUse → Bash matcher
├── scripts/scan_secrets.py    # scanner (stdlib only)
└── README.md
```
