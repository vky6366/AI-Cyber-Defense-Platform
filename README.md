# Kavach AI

**The Tier-1 SOC analyst that shows its work.**

Kavach AI is an evidence-first AI Tier-1 SOC analyst for MSSPs and SMB security teams. Deterministic Sigma-style rules decide what fires, the engine correlates and enriches the evidence, and an optional LLM drafts the executive narrative — every claim links back to the raw log line, MITRE ATT&CK technique and analyst approval.

> This repository is the v0.2 rebuild of the original AI-Cyber-Defense-Platform prototype (LangGraph + MCP + Streamlit-era demo) into a multi-tenant, sellable product.

---

## What's in the box

| Capability | Status |
|---|---|
| Multi-tenant workspaces (org isolation on every query) | ✅ |
| Auth: email/password (PBKDF2), JWT sessions, hashed API keys (`kvch_live_…`), roles `owner / analyst / viewer` | ✅ |
| Log ingestion: SSH auth.log, Apache/Nginx access.log, bash history (HISTTIMEFORMAT aware), JSON logs, auto format detection | ✅ |
| Deterministic rule engine (11 rules, 9 ATT&CK techniques, 3 rule kinds: match / threshold / sequence) | ✅ |
| Incident correlation (attacker IP → host fallback) + evidence dedupe + timeline | ✅ |
| Threat intel enrichment (AbuseIPDB for public IPs only, 12h cache, graceful when unconfigured) | ✅ |
| Deterministic Markdown incident report (executive summary, timeline, MITRE table, playbook actions) | ✅ |
| Optional LLM analyst draft (OpenAI-compatible, 25s timeout, strict JSON validation, never decides detections) | ✅ |
| Human-in-the-loop approval / rejection with analyst notes, status guardrails and full audit trail | ✅ |
| Plan quotas & usage metering (incidents/month, events, LLM tokens) | ✅ |
| Web console (dependency-free, no CDN, escaped Markdown renderer, CSP) | ✅ |
| Audit log, team seats, API key management | ✅ |
| Test suite (27 tests) + labeled detection eval (13/13) + CI workflow | ✅ |
| Docker image (non-root) + docker-compose (Postgres 16) | ✅ |
| SSO/SAML, real-time SIEM connectors, SOC 2 | 🗺️ roadmap (see `docs/ARCHITECTURE.md`) |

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

Open <http://localhost:8000>:

1. **Create account** — you get a Pilot workspace (200 incidents/month, 3 seats) and a one-time API key.
2. Click **Run sample attack** — the bundled SSH + web + bash attack is parsed, correlated into one Critical incident, enriched and reported.
3. Open the incident → review evidence → **Approve** or **Reject** with analyst notes.
4. API docs: <http://localhost:8000/docs>

Optional CLI seed (demo org + sample incident):

```bash
python -m app.cli seed          # demo@kavach.local / KavachDemo123!
python -m app.cli reset-db      # development only
```

### Docker Compose (app + PostgreSQL 16)

```bash
cp .env.example .env            # set a strong JWT_SECRET in .env
docker compose up --build
```

---

## How it works

```
            ┌────────────────────────────────────────────────────────────────────────┐
 Log files  │  Parsers (ssh / web / bash / json) ──► ParsedEvent (one schema)        │
 JSON API ─►│        │                                                               │
            │        ▼                                                               │
            │  Rule engine (rules/builtin.yaml)                                      │
            │    match · threshold · sequence   ──► Finding(rule, MITRE, evidence)   │
            │        │                                                               │
            │        ▼                                                               │
            │  Correlator: group by source IP (host fallback) → Incident              │
            │        │                                                               │
            │        ▼                                                               │
            │  Enrichment (AbuseIPDB, cached, public IPs only)                       │
            │        │                                                               │
            │        ▼                                                               │
            │  Report renderer (deterministic Markdown)  ◄── optional LLM draft      │
            │        │                                        (never detects)         │
            │        ▼                                                               │
            │  Analyst approval gate (HITL) ──► audit log · usage metering           │
            └────────────────────────────────────────────────────────────────────────┘
                                   Multi-tenant FastAPI + Postgres/SQLite
```

**Design principle:** the LLM never decides whether something is a threat. Rules and parsers are deterministic and testable; the LLM only drafts narrative text from structured findings, with untrusted log data sanitised, truncated, JSON-encoded and wrapped as untrusted content. If the LLM is unavailable or returns garbage, the deterministic report stands alone.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full as-built and scaling design.

---

## Detection rules

Rules live in [`rules/builtin.yaml`](rules/builtin.yaml) and are hot-loadable data, not code.

| Rule | Detection | Severity | ATT&CK |
|---|---|---|---|
| KVC-001 | SSH brute force (≥5 failures / 10 min / IP) | High | T1110.001 Password Guessing |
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

Evidence output includes exact matched events; the incident timeline is built only from rule-matched events so analysts can verify every claim.

---

## API overview

All `/api/v1/*` endpoints require either `Authorization: Bearer <jwt>` or `X-API-Key: kvch_live_…`.

| Method & path | Description |
|---|---|
| `POST /api/v1/auth/signup` | Create workspace + owner + default API key (key shown once) |
| `POST /api/v1/auth/login` | Get JWT access token |
| `GET /api/v1/auth/me` | Current principal + workspace |
| `POST /api/v1/ingest` | Multipart upload of log files (≤20 files, ≤10 MB each) |
| `POST /api/v1/ingest/json` | Push JSON log entries (`{"logs":[...], "source_name": "..."}`) |
| `POST /api/v1/demo/sample` | Run bundled sample attack (onboarding/demo) |
| `GET /api/v1/incidents` | List incidents (`?severity=&status=&limit=&offset=`) |
| `GET /api/v1/incidents/{id}` | Full incident: report, events, intel, MITRE, actions |
| `POST /api/v1/incidents/{id}/approve` | Approve response (`{"notes": "..."}`), owner/analyst only |
| `POST /api/v1/incidents/{id}/reject` | Reject response (`{"notes": "..."}`), owner/analyst only |
| `GET /api/v1/stats` | Dashboard counters |
| `GET /api/v1/usage` | Plan, incident quota, events, LLM tokens |
| `GET /api/v1/api-keys` / `POST` / `DELETE /{id}` | Manage organisation API keys |
| `GET /api/v1/team` / `POST /api/v1/team` | List / add team members (owner, seat-limited) |
| `GET /api/v1/audit-logs` | Audit trail (owner only) |
| `GET /health` | Liveness + LLM status |

Quick API example:

```bash
# Run the sample attack with an API key
curl -X POST http://localhost:8000/api/v1/demo/sample \
  -H "X-API-Key: kvch_live_..."

# Push JSON logs
curl -X POST http://localhost:8000/api/v1/ingest/json \
  -H "X-API-Key: kvch_live_..." -H "Content-Type: application/json" \
  -d '{"logs":[{"timestamp":"2026-07-12T10:00:01Z","ip":"203.0.113.5","event":"login_failed","user":"root"}]}'
```

Plan quotas are configured in `app/config.py` (`pilot` 200 incidents / 3 seats, `growth` 2,500 / 10, `scale` 10,000 / 50, `enterprise` 100,000 / 500). Hitting the quota returns `402` with an upgrade message.

---

## Testing & detection quality

```bash
pytest -q                    # 27 passed
python -m evals.run_eval     # 13/13 cases, 100% technique recall, 0 benign false positives
```

- `tests/` covers auth, roles, seat limits, tenant isolation, quota enforcement, parsers, rule windows/sequences, prompt-injection resistance, approval flow, audit trail, demo endpoint and security headers.
- `evals/dataset.json` is a labeled regression set (benign traffic, brute force, compromise, recon, secret probing, RCE attempt, reverse shell, download-execute, credential dump, persistence, prompt injection, JSON aliases, multi-attacker) used as a CI gate.

---

## Project layout

```
app/
  main.py          FastAPI app, middleware (CSP/security headers, rate limit), error handlers
  config.py        Environment-driven settings + plan catalogue
  db.py models.py  SQLAlchemy 2.0 models (org, user, api key, incident, event, intel, audit, usage)
  security.py      PBKDF2 passwords, JWT, hashed API keys, Principal + role dependencies
  parsers.py       SSH / web / bash / JSON parsers + format auto-detection
  rules.py         Rule engine (match, threshold, sequence) — loads rules/builtin.yaml
  pipeline.py      Correlate → enrich → optional LLM draft → report → quota/usage → audit
  enrich.py        AbuseIPDB lookups with cache, private-IP protection, graceful fallback
  llm.py           Optional LLM narrative layer with sanitisation + strict validation
  report.py        Deterministic Markdown report renderer
  playbooks.py     Curated response playbooks per technique
  routers/         auth · ingest · incidents
  cli.py           seed / reset-db
rules/builtin.yaml Detection rules
frontend/          Zero-dependency web console (index.html, app.js, styles.css)
samples/           Bundled attack, benign and prompt-injection logs
tests/             pytest suite
evals/             Labeled detection eval + runner
docs/              Architecture, security, financials, GTM, pilot offer, pitch deck
deck/              Interactive pitch deck (open deck/index.html)
```

---

## Security posture (short version)

- Tenant isolation enforced on every query; cross-tenant access returns `404`.
- Password hashing PBKDF2-HMAC-SHA256 (210k iterations); API keys stored as SHA-256 hashes with prefix display only.
- No stack traces to clients; validation errors are compacted.
- Strict CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`; UI renders all untrusted content escaped.
- Auth endpoints rate-limited (30 requests / 5 min / IP); upload and event limits enforced.
- LLM input sanitised/truncated and explicitly treated as untrusted data; prompt injection cannot suppress deterministic detection.
- No secrets in the repo; `.env.example` documents every variable.

Full threat model and known gaps: [`docs/SECURITY.md`](docs/SECURITY.md).

---

## Startup docs

| Document | Contents |
|---|---|
| [`docs/PITCH_DECK.md`](docs/PITCH_DECK.md) + [`deck/index.html`](deck/index.html) | 15-slide investor/customer pitch deck (open the HTML file in a browser, arrow keys to navigate) |
| [`docs/FINANCIALS.md`](docs/FINANCIALS.md) | Build & run costs (USD + INR), pricing, unit economics, projections, funding ask |
| [`docs/GTM.md`](docs/GTM.md) | ICP, buyer personas, pricing sheet, outreach scripts, first-10-clients plan |
| [`docs/PILOT_OFFER.md`](docs/PILOT_OFFER.md) | One-page pilot offer with success metrics |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | As-built architecture and scale-up plan |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Controls, threat model, gaps, disclosure policy |

---

## License

MIT — see [`LICENSE`](LICENSE).
