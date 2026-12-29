# Kavach AI

**The Tier-1 SOC analyst that shows its work.**

Kavach AI is an evidence-first AI Tier-1 SOC analyst for MSSPs and SMB security teams. Deterministic Sigma-style rules decide what fires, the engine correlates and enriches the evidence, and an optional LLM drafts the executive narrative — every claim links back to the raw log line, MITRE ATT&CK technique and analyst approval.

This repository is the v0.3 rebuild of the original AI-Cyber-Defense-Platform prototype into a full, self-serve product: marketing website + multi-tenant console + API.

---

## What's in the box

| Capability | Status |
|---|---|
| **Marketing website** at `/` (pricing, FAQ, security, demo-request form → leads) | ✅ |
| **Product console** at `/app/` (signup, dashboard, incidents, clients, tuning, alerts, API keys, team, leads, audit) | ✅ |
| Multi-tenant workspaces (organisation isolation on every query) | ✅ |
| Auth: PBKDF2 passwords, JWT sessions, hashed API keys (`kvch_live_…`), roles `owner / analyst / viewer`, seat limits | ✅ |
| **MSSP end-client sub-accounts** — scope, filter, brand incidents/reports/PDF/share links per client | ✅ |
| **PDF report export** (fpdf2, client/org branded) + **expiring, revocable read-only share links** with public report page & PDF | ✅ |
| **Alerts**: Slack, Microsoft Teams, generic webhook (SSRF-guarded) and email (SMTP) with minimum-severity rules | ✅ |
| Ingestion: file upload, JSON, **syslog webhook, Wazuh alerts, Elastic/ECS**, mixed line streams | ✅ |
| Parsers & sources: SSH auth.log, Apache/Nginx access, bash history, JSON, **Windows Event Log / Sysmon**, **AWS CloudTrail**, **Elastic ECS** | ✅ |
| Deterministic rule engine: **13 rules, 12 ATT&CK techniques** (match / threshold / sequence) | ✅ |
| **Suppressions (allowlist)** per tenant + **custom YAML rules** (`CUS-…`, validated, tenant-scoped) | ✅ |
| Incident correlation, evidence dedupe, timeline, threat intel (AbuseIPDB, cached, public IPs only), playbooks | ✅ |
| Deterministic Markdown report + optional LLM analyst draft (sanitised, validated, never decides detections) | ✅ |
| Human-in-the-loop approve/reject with notes, status guards, audit trail | ✅ |
| Plan quotas & usage metering (incidents/month, events, LLM tokens) | ✅ |
| Test suite (**44 tests**) + labeled detection eval (**16/16**, 100% technique recall, 0 benign FP) + CI | ✅ |
| Docker image (non-root) + docker-compose (Postgres 16) | ✅ |
| Billing checkout, password reset emails, SSO/SAML, SOC 2 | 🗺️ roadmap — see `docs/ARCHITECTURE.md` |

---

## Quick start (local)

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
pip install -r requirements-dev.txt

cp .env.example .env          # optional for local dev; SQLite works out of the box
uvicorn app.main:app --reload --port 8000
```

- **Website:** <http://localhost:8000/>
- **Console / signup:** <http://localhost:8000/app/> (or `/app/?signup=1`)
- **API docs:** <http://localhost:8000/docs>

Try it in 60 seconds:
1. Open `/app/?signup=1` → create a workspace → copy the one-time API key.
2. (Optional) go to **Clients** → add an end client like "Acme Finance".
3. On **Overview**, pick the client and click **Run sample attack** — a Critical incident with evidence, MITRE mapping and timeline is created.
4. Open the incident → review evidence → **Download PDF**, **Create share link**, then **Approve** or **Reject** with notes.
5. Go to **Tuning** to add a suppression or a custom YAML rule; go to **Alerts** to add a Slack/Teams/webhook/email channel.

Optional CLI seed (demo org + sample incident):

```bash
python -m app.cli seed          # demo@kavach.local / KavachDemo123!
python -m app.cli reset-db      # development only
```

### Docker Compose (app + PostgreSQL 16)

```bash
cp .env.example .env            # set a strong JWT_SECRET + PUBLIC_BASE_URL
docker compose up --build
```

---

## How it works

```
            ┌──────────────────────────────────────────────────────────────────────────┐
 Log files  │  Parsers (ssh / web / bash / json / windows / cloudtrail / wazuh / ecs)  │
 JSON API ─►│        │                                                                 │
 Syslog    ─►│       ▼                                                                 │
 Wazuh     ─►│  Rule engine (builtin YAML + tenant CUS-* rules)                        │
 Elastic   ─►│    match · threshold · sequence  ──► Finding(rule, MITRE, evidence)     │
            │        │  ──► suppressions (per-tenant allowlist)                       │
            │        ▼                                                                 │
            │  Correlator: group by source IP (host fallback) → Incident              │
            │        │                                                                 │
            │        ▼                                                                 │
            │  Enrichment (AbuseIPDB, cached, public IPs only)                         │
            │        │                                                                 │
            │        ▼                                                                 │
            │  Deterministic report ◄── optional LLM draft (never detects)             │
            │        │                                                                 │
            │        ├─► PDF · share link · Slack/Teams/webhook/email alerts           │
            │        ▼                                                                 │
            │  Analyst approval gate (HITL) ──► audit log · usage metering             │
            └──────────────────────────────────────────────────────────────────────────┘
                                   Multi-tenant FastAPI + Postgres/SQLite
```

**Design principle:** the LLM never decides whether something is a threat. Rules and parsers are deterministic and testable; the LLM only drafts narrative text from structured findings, with untrusted log data sanitised, truncated, JSON-encoded and wrapped as untrusted content. If the LLM is unavailable or returns garbage, the deterministic report stands alone.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full as-built and scaling design.

---

## Detection rules (13 rules · 12 techniques)

Rules live in [`rules/builtin.yaml`](rules/builtin.yaml) and are data, not code. Tenants can add their own rule packs in the console (**Tuning**).

| Rule | Detection | Severity | ATT&CK |
|---|---|---|---|
| KVC-001 | SSH/Windows brute force (≥5 failures / 10 min / IP) | High | T1110.001 Password Guessing |
| KVC-002 | Successful login after brute force (sequence) | Critical | T1078 Valid Accounts |
| KVC-003 | Web recon / enumeration (sensitive paths or 4xx/5xx burst) | Medium | T1595.002 Vulnerability Scanning |
| KVC-004 | Sensitive file / secret probing (`.git`, `.env`, `id_rsa`, …) | High | T1552.001 Credentials In Files |
| KVC-005 | Web exploitation attempt (cmd/SQLi/traversal/JNDI payloads) | High | T1190 Exploit Public-Facing App |
| KVC-006 | Reverse shell command | Critical | T1059.004 Unix Shell |
| KVC-007 | Download and execute (`curl … \| sh`) | High | T1105 Ingress Tool Transfer |
| KVC-008 | Suspicious payload execution (`chmod +x … && ./…`) | High | T1059.004 Unix Shell |
| KVC-009 | Credential dumping (`/etc/shadow`, mimikatz, lsass, …) | High | T1003 OS Credential Dumping |
| KVC-010 | Privilege escalation attempt (`sudo -l`, SUID find, …) | Medium | T1548.003 Sudo |
| KVC-011 | Persistence (cron, systemd, rc.local, authorized_keys) | Medium | T1053.003 Cron |
| KVC-012 | Cloud identity persistence / evasion (IAM access keys, policies, trail tampering) | High | T1098 Account Manipulation |
| KVC-013 | Suspicious PowerShell (encoded command, IEX, download cradle) | High | T1059.001 PowerShell |

Evidence output includes exact matched events; the incident timeline is built only from rule-matched events so analysts can verify every claim.

### Connectors

| Endpoint | Accepts |
|---|---|
| `POST /api/v1/ingest` | Multipart files (SSH auth.log, Apache/Nginx access, bash history, JSON — auto-detected; ≤20 files, ≤10 MB each) |
| `POST /api/v1/ingest/json` | `{"logs": [...], "client_id": "...", "source_name": "..."}` — JSON aliases, Windows Event Log/Sysmon, CloudTrail, ECS fields |
| `POST /api/v1/ingest/syslog` | `text/plain` mixed SSH/web/JSON lines or `{"lines": [...]}` |
| `POST /api/v1/ingest/wazuh` | Wazuh alert, list of alerts or `{"alerts": [...]}` |
| `POST /api/v1/ingest/elastic` | Elasticsearch/OpenSearch hits (`hits.hits[]._source`) with ECS fields |

---

## API overview

All `/api/v1/*` endpoints require `Authorization: Bearer <jwt>` or `X-API-Key: kvch_live_…`, except `/auth/signup`, `/auth/login`, `/leads` and the public `/share/{token}` pages.

| Method & path | Description |
|---|---|
| `POST /api/v1/auth/signup` / `login` · `GET /auth/me` | Workspace signup (owner + default API key), login, current principal |
| `POST /api/v1/ingest` · `/ingest/json` · `/ingest/syslog` · `/ingest/wazuh` · `/ingest/elastic` | Log ingestion (all accept optional `client_id`) |
| `POST /api/v1/demo/sample` | Run bundled sample attack (onboarding/demo) |
| `GET /api/v1/incidents` | List (`?severity=&status=&client_id=&limit=&offset=`) |
| `GET /api/v1/incidents/{id}` | Full incident: report, events, intel, MITRE, actions, client |
| `GET /api/v1/incidents/{id}/report.pdf` | Client/org branded PDF export |
| `POST /api/v1/incidents/{id}/approve` / `reject` | HITL decision with notes (owner/analyst) |
| `POST /api/v1/incidents/{id}/share` · `GET …/shares` · `DELETE /api/v1/shares/{id}` | Create/list/revoke expiring read-only report links |
| `GET /share/{token}` · `GET /share/{token}/pdf` | Public read-only report page and PDF (no auth, escaped HTML, noindex) |
| `GET/POST/PATCH /api/v1/clients` | MSSP end-client sub-accounts (scope + branding) |
| `GET/POST/DELETE /api/v1/suppressions` | Allowlist findings by rule + field (exact/regex, optional expiry) |
| `GET/POST/DELETE /api/v1/custom-rules` | Tenant YAML rule packs (`CUS-…`, validated, max 25 rules) |
| `GET/POST/DELETE /api/v1/notifications` · `POST …/{id}/test` | Slack/Teams/webhook/email alert channels |
| `GET/POST/DELETE /api/v1/api-keys` | Organisation API keys (hashed, revocable) |
| `GET/POST /api/v1/team` | Team members (owner, seat-limited) |
| `POST /api/v1/leads` (public) · `GET /api/v1/leads` (operators) | Website demo requests |
| `GET /api/v1/stats` · `/usage` · `/audit-logs` · `/health` | Dashboard, quotas, audit trail (owner), liveness |

Quick API example:

```bash
# Run the sample attack with an API key
curl -X POST http://localhost:8000/api/v1/demo/sample \
  -H "X-API-Key: kvch_live_..."

# Push a generic syslog batch
curl -X POST http://localhost:8000/api/v1/ingest/syslog \
  -H "X-API-Key: kvch_live_..." -H "Content-Type: text/plain" \
  --data-binary @auth.log
```

Plan quotas are configured in `app/config.py` (`pilot` 200 incidents / 3 seats, `growth` 2,500 / 10, `scale` 10,000 / 50, `enterprise` 100,000 / 500). Hitting the quota returns `402` with an upgrade message.

---

## Testing & detection quality

```bash
pytest -q                    # 44 passed
python -m evals.run_eval     # 16/16 cases, 100% technique recall, 0 benign false positives
```

- `tests/` covers auth, roles, seat limits, tenant isolation, quotas, parsers, rule windows/sequences, prompt-injection resistance, approval flow, audit trail, clients, PDF export, share-link lifecycle + XSS escaping, notifications + SSRF guards, syslog/Wazuh/Elastic/Windows/CloudTrail ingestion, suppressions, custom rules, leads privacy, website/console serving and security headers.
- `evals/dataset.json` is a labeled regression set (benign, brute force, compromise, recon, secret probing, RCE attempt, reverse shell, download-execute, credential dump, persistence, prompt injection, JSON aliases, Windows 4625/4688, PowerShell encoded, CloudTrail IAM, multi-attacker) used as a CI gate.

---

## Project layout

```
app/
  main.py          FastAPI app, middleware (CSP/security headers, rate limit), error handlers, static mounts
  config.py        Environment-driven settings + plan catalogue
  db.py models.py  SQLAlchemy 2.0 models (org, user, api key, client, incident, event, intel, share, audit, usage,
                   notification channel, suppression, custom rule, lead)
  security.py      PBKDF2 passwords, JWT, hashed API keys, Principal + role dependencies
  parsers.py       SSH / web / bash / JSON (Windows, CloudTrail, ECS) / Wazuh / mixed syslog parsers
  rules.py         Rule engine (match, threshold, sequence), custom-rule validation, suppressions
  pipeline.py      Correlate → suppress → enrich → optional LLM draft → report → alerts → quota/usage → audit
  enrich.py        AbuseIPDB lookups with cache, private-IP protection, graceful fallback
  llm.py           Optional LLM narrative layer with sanitisation + strict validation
  report.py        Deterministic Markdown report renderer
  pdf.py           PDF export (fpdf2)
  share_page.py    Public report page + safe Markdown→HTML converter
  notify.py        Slack / Teams / webhook / email dispatch with SSRF guard
  playbooks.py     Curated response playbooks per technique
  routers/         auth · ingest · incidents · clients · tuning · notifications · share · leads
  cli.py           seed / reset-db
rules/builtin.yaml Detection rules (13)
frontend/          Zero-dependency console app (served at /app)
website/           Marketing website (served at /)
samples/           Bundled attack, benign and prompt-injection logs
tests/             pytest suite (44 tests)
evals/             Labeled detection eval (16 cases) + runner
docs/              Architecture, security, financials, GTM, pilot offer, pitch deck
deck/              Interactive pitch deck (open deck/index.html)
```

---

## Security posture (short version)

- Tenant isolation enforced on every query; cross-tenant access returns `404` (including clients, shares, suppressions, rules, notifications).
- Passwords PBKDF2-HMAC-SHA256 (210k iterations); API keys stored as SHA-256 hashes; share-link tokens stored as SHA-256 hashes with expiry + revocation.
- Webhook alert targets must be HTTPS and resolve only to public IPs (SSRF guard, no redirects); private IPs never sent to third-party intel.
- Public share pages escape all untrusted Markdown, use a `default-src 'none'` CSP and `X-Robots-Tag: noindex`.
- Website leads are visible only to operators listed in `PLATFORM_ADMIN_EMAILS`.
- No stack traces to clients; validation errors compacted; auth/signup/lead endpoints rate-limited.
- Strict CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`; console renders all untrusted content escaped.
- LLM input sanitised/truncated and explicitly treated as untrusted; prompt injection cannot suppress deterministic detection.
- No secrets in the repo; `.env.example` documents every variable.

Full threat model and known gaps: [`docs/SECURITY.md`](docs/SECURITY.md).

---

## Startup docs

| Document | Contents |
|---|---|
| [`docs/PITCH_DECK.md`](docs/PITCH_DECK.md) + [`deck/index.html`](deck/index.html) | 15-slide investor/customer pitch deck (arrow keys to navigate, `P` to print) |
| [`docs/FINANCIALS.md`](docs/FINANCIALS.md) | Build & run costs (USD + INR), pricing, unit economics, projections, funding ask |
| [`docs/GTM.md`](docs/GTM.md) | ICP, buyer personas, pricing sheet, outreach scripts, first-10-clients plan |
| [`docs/PILOT_OFFER.md`](docs/PILOT_OFFER.md) | One-page pilot offer with success metrics |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | As-built architecture and scale-up plan |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Controls, threat model, gaps, disclosure policy |

---

## License

MIT — see [`LICENSE`](LICENSE).
