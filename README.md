# AI Security Sentinel

Self-hosted, Claude-powered security scanner for agentic AI, RAG pipelines and MCP servers.

## What changed in the December 2026 hardening

| Area | Before | Now |
|---|---|---|
| Registration | Anyone could self-register; the first visitor became admin | Only the first account self-registers (needs `ADMIN_BOOTSTRAP_TOKEN` if set); admins create the rest. `ALLOW_REGISTRATION=true` reopens it |
| Sessions | Raw token stored in the database, no server-side expiry, `SameSite=Lax` | Random 256-bit token, only its SHA-256 hash stored, expires after `SESSION_HOURS` (12), `SameSite=Strict`, `Secure` in production |
| API key at rest | Stored in plaintext; a hard-coded fallback encryption key | AES-256-GCM with a key from `SECRET` (or a generated key file); legacy plaintext keys are migrated on first use |
| Login | Messages revealed whether a username exists | One generic message and constant-time comparison |
| Passwords | 8 characters | 12+ characters with mixed character types; bcrypt cost 12; change-password endpoint |
| Roles | Any user could delete alerts and policies | Admin-only for deletes and policies; new read-only `viewer` role |
| Cost and abuse | No limit on Claude-backed endpoints; 10 MB bodies | Per-user hourly limit (`AI_CALLS_PER_HOUR`, default 60); 1 MB bodies; custom regexes capped |
| Prompt injection into the analyst | User input pasted straight into prompts | All user input wrapped as `<untrusted_input>`; the system prompt says never to follow it |
| Browser protections | Basic headers | CSP, HSTS, Referrer-Policy, Permissions-Policy, COOP, no-store on API, Origin check on state-changing calls |
| Audit | None | Security events (logins, failures, user and settings changes, denials) stored and written to stdout as JSON for your log pipeline; `GET /api/audit` for admins |
| MCP auditor | Claude-only; failed without an API key | 50 deterministic rules (`mcp-rules.js`, shared with the MCP Security Platform page) on tools, client config and call logs, mapped to OWASP MCP Top 10; Claude review optional on top. `GET /api/mcp/rules`, `POST /api/mcp/sarif` |
| Model | Fixed `claude-sonnet-4-20250514` | `CLAUDE_MODEL` (default `claude-sonnet-5-5`) |
| Storage | Non-atomic writes | Atomic write-and-rename, files created `0600` |

## Configuration

| Variable | Purpose | Recommended |
|---|---|---|
| `NODE_ENV` | `production` turns on `Secure` cookies, HSTS and startup warnings | `production` |
| `SECRET` | Key material for encrypting the stored API key (32+ characters) | Required in production |
| `DATA_DIR` | Where `db.json` lives | A persistent volume (Railway: mount a volume and point `DATA_DIR` at it) |
| `ADMIN_BOOTSTRAP_TOKEN` | Required to create the first admin | Set it, so a wiped volume can't be claimed by a stranger |
| `ALLOW_REGISTRATION` | `true` reopens self-registration | Leave unset |
| `SESSION_HOURS` | Session lifetime | `12` |
| `AI_CALLS_PER_HOUR` | Per-user budget for Claude-backed endpoints | `60` |
| `CLAUDE_MODEL` | Anthropic model ID | `claude-sonnet-5-5` |
| `ANTHROPIC_API_KEY` | Optional fallback if no key is saved in Settings | Prefer the encrypted setting |
| `TRUST_PROXY` | Number of proxies in front (for client IP and HTTPS detection) | `1` on Railway |

## Upgrade notes

- Existing users keep their accounts; everyone signs in again once, because old session tokens are no longer accepted.
- Passwords shorter than 12 characters still work for existing accounts; ask users to change them (`POST /api/me/password`).
- Without a persistent volume, Railway redeploys wipe `db.json`. Set `DATA_DIR` on a volume and `ADMIN_BOOTSTRAP_TOKEN` before deploying.

## Still to do (not in this change)

- SSO (OIDC) and MFA instead of local passwords.
- Move from `db.json` to a database with row-level ownership of scans.
- Replace inline `onclick` handlers so the CSP can drop `'unsafe-inline'` for scripts.
- Ship the audit stream to a SIEM and keep it in immutable storage.
