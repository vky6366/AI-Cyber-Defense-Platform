# Kavach AI — Security & Trust

Kavach processes sensitive security telemetry. We hold ourselves to the standard we sell.

## Implemented controls (v0.2)

### Authentication & authorization
- Passwords hashed with PBKDF2-HMAC-SHA256 (210,000 iterations, 16-byte random salt per user), verified in constant time.
- Sessions: HS256 JWTs with expiry (`exp`, default 12h), validated on every request. `JWT_SECRET` is required from environment; a warning is logged in production if the dev default is used.
- API keys: `kvch_live_<random>` tokens are shown once; only a SHA-256 hash and a short display prefix are stored; keys are revocable and carry `last_used_at`.
- Roles: `owner` (billing/team/audit/approve), `analyst` (ingest/approve/keys), `viewer` (read-only). Sensitive routes use `require_role(...)`.
- Login and signup are rate-limited (30 requests / 5 min / IP). Failed logins return a generic error (no account enumeration on login).

### Tenant isolation
- Every tenant-owned table has `org_id`. Every query filters on the authenticated principal's `org_id`.
- Reading, approving or rejecting another tenant's incident returns `404`, never leaking existence.
- Tests cover cross-tenant reads, approvals and audit-log isolation.

### Input & output hygiene
- Upload limits: 10 MB per file, 40 MB per request, max 20 files, max 20,000 events per ingest.
- All log-derived strings are control-character stripped and length-capped before storage or prompt use.
- Global exception handler returns generic `500 Internal server error`; tracebacks are logged server-side only.
- FastAPI validation errors are reduced to location + short message.
- Frontend never uses an external CDN or inline scripts; Markdown is escaped before formatting and rendered under a strict CSP (`script-src 'self'; frame-ancestors 'none'; object-src 'none'`).
- Headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store` on API responses.

### Prompt-injection & LLM safety
- The LLM is not a detector and has no tools/execution capability; it cannot create, close or approve incidents.
- Only structured, sanitised excerpts are sent (≤40 events, each field truncated), JSON-encoded inside `<untrusted_data>` delimiters, with a system prompt instructing the model to treat all content as data and ignore embedded instructions.
- Output must parse as a single JSON object with `summary` (string) and `recommendations` (≤5 strings); anything else is discarded and the deterministic report is used.
- The AI-drafted section is clearly labelled **draft — verify against evidence**.
- Tests verify injected instructions in logs do not suppress detection.
- No LLM key configured → zero external data transfer; deterministic reports are complete on their own.

### Third-party data sharing
- Only public IP addresses are sent to AbuseIPDB (private, loopback, reserved and documentation ranges are skipped; see `app/enrich.py`).
- AbuseIPDB is optional; without a key, enrichment records `not_checked` and never calls out.
- No analytics, ads, telemetry or tracking in the product or console.

### Auditability
- Append-only audit events for: signup, login, API key created/revoked, team member created, ingest completed, incident created, incident approved/rejected.
- Approvals append an immutable `## Human Approval` section (decision, analyst, UTC time, notes) to the incident report, and status transitions are guarded (double-approval returns `409`).

### Deployment
- Container runs as non-root UID 10001 with a read-only root filesystem in Compose, and a healthcheck.
- Dependencies are pinned in `requirements.txt`.
- No secrets are committed; `.env` is git-ignored and `.env.example` documents required variables.

## v0.3 additions (clients, sharing, alerts, connectors, tuning)

- **Client sub-accounts:** every client operation filters by `org_id`; cross-tenant reads/updates/ingest return `404`.
- **Share links:** 256-bit random tokens, only SHA-256 hashes stored; expiry enforced server-side, revocation immediate; public pages render escaped Markdown with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`, `X-Robots-Tag: noindex, nofollow`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`; no scripts on public pages.
- **Webhook alerts (SSRF guard):** targets must be `https://`, reject localhost/`.local`/`.internal` and literal private/loopback IPs at creation, and are DNS-resolved at delivery with every resolved address required to be globally routable; redirects are not followed; timeout 6s. Delivery failures never affect ingestion.
- **Email alerts:** optional SMTP with STARTTLS; credentials only from environment; no email sent when SMTP is not configured.
- **Lead capture:** public form is rate-limited (shared auth limiter), validated, length-capped; listing requires owner role **and** membership in `PLATFORM_ADMIN_EMAILS` (empty list = nobody).
- **Suppressions & custom rules:** tenant-scoped, validated on save (regex compilation, size caps, `CUS-` prefix, max 25 rules/pack), audited on create/delete. Suppressions can only remove findings; they cannot create or alter evidence.
- **Connectors:** all ingest endpoints authenticate with the same JWT/API-key principal, enforce the same upload/event limits and quota, and never write raw files to disk.
- **LLM input** now includes additional normalised fields (event detail is still sanitised, truncated and JSON-encoded as untrusted data); no new tool or action capability was added.

## Known gaps (honest list — roadmap)

| Gap | Impact | Planned fix |
|---|---|---|
| No self-serve billing / checkout | Plan upgrades are manual (quota returns 402) | Stripe/Razorpay checkout + webhook in next milestone |
| No password reset / email verification | Users cannot recover accounts themselves | SMTP-backed reset tokens next milestone |
| No MFA / SSO / SAML | Enterprise buyers require SSO | Phase 3 (OIDC/SAML + TOTP) |
| No SOC 2 / ISO 27001 certification | Blocks mid-market/regulated deals | SOC 2 Type I after 5–10 paying clients, Type II by month 12–18 |
| Rate limiting is in-process | Not shared across replicas | Redis token bucket in Phase 2 |
| No PII redaction before optional LLM/AbuseIPDB calls | Usernames/paths could contain PII | Configurable redaction rules + regional/BYO LLM in Phase 2 |
| No encryption-at-rest beyond cloud disk encryption | Sensitive evidence at rest | App-level field encryption / KMS in Phase 2 |
| No automated response execution | Recommendation-only by design | Opt-in integrations with explicit approval in Phase 3 |
| SQLite default for local dev | Concurrency limits | PostgreSQL required in production (`docker-compose.yml` uses Postgres 16) |
| No formal pen test / bug bounty yet | Unknown unknowns | External pen test before first enterprise contract |
| In-memory enrichment cache | Cache lost on restart | Redis/DB cache in Phase 2 |
| No data-retention job | Evidence accumulates | Retention policy + nightly purge job in Phase 2 |

## Responsible disclosure

Found a vulnerability? Email **security@kavach.ai** (placeholder — set up before launch) with steps to reproduce. We aim to acknowledge within 48 hours and will not pursue legal action against good-faith research that respects user privacy and avoids data destruction. Please do not open public GitHub issues for security reports.

## Incident response commitment

- We will notify affected customers within 72 hours of confirming a breach affecting their data, with scope, timeline and remediation.
- We maintain a sub-processor list (hosting region, LLM provider if enabled, AbuseIPDB if enabled) and will publish DPAs before paid onboarding.
