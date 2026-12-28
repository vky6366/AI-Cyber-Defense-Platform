# Kavach AI — Architecture (as built + how it scales)

## 1. Design principles

1. **Deterministic detection first.** Rules decide what is a threat. The LLM never gates, suppresses or invents detections.
2. **Evidence over assertions.** Every incident stores the exact rule-matched events (raw lines) that triggered it. Reports embed the evidence timeline.
3. **Human-in-the-loop by default.** Medium/High/Critical incidents start in `pending_approval`; only an owner/analyst can approve or reject, and every decision is audited.
4. **Multi-tenant from line one.** Every table row carries `org_id`; every query filters by the authenticated principal's org. Cross-tenant access returns 404.
5. **Fail closed for auth, fail open for optional enrichment.** Missing AbuseIPDB or LLM keys never break the pipeline; incidents still complete with `not_checked` intel and a deterministic report.
6. **Boring, replaceable infrastructure.** FastAPI + SQLAlchemy + Postgres/SQLite. No vector DB or agent framework required on the hot path.

## 2. What changed from the original prototype

| Original AI-Cyber-Defense-Platform | Kavach AI v0.2 | Why |
|---|---|---|
| Single-tenant, no auth, `CORS *` | Multi-tenant orgs, JWT + hashed API keys, roles, audit log | Can't sell a security tool without auth/tenancy |
| LangGraph agents call gpt-4o-mini to *detect* threats | YAML rule engine (match/threshold/sequence) + optional LLM narrative | Deterministic, testable, cheaper, prompt-injection resistant |
| Per-incident MCP process/SSE session + ChromaDB + sentence-transformers | In-process cached enrichment (AbuseIPDB, private-IP safe) + curated playbooks | Removes multi-GB image, cold starts and per-incident process spawns |
| Sync LLM calls inside async endpoints | Async pipeline only for optional LLM; detections are fast sync code | No event-loop blocking on uploads |
| Broken ingestion→API payload, `cmdline` vs `command` schema drift | One `ParsedEvent` schema across parsers, rules, report, API | Fixes silent privilege-escalation misses |
| Hardcoded DB password, tracebacks returned, `innerHTML` MD rendering | No secrets in repo, generic 500s, escaped Markdown renderer + CSP | Basic product security |
| Mocked "tests" that don't validate behaviour | 27 pytest tests + 13-case labeled detection eval as CI gate | Accuracy and regressions are measurable |
| Torch-heavy Docker image | Slim Python 3.12 image, non-root, pinned deps, healthcheck | Fast deploys, smaller attack surface |

## 3. Request flow

### 3.1 Ingest

```
POST /api/v1/ingest (multipart)  ──► per-file size + total size check
        │                              decode utf-8 (replace), detect format
        ▼
parse_content() ──► list[ParsedEvent]   (ssh | web | bash | json)
        │
        ▼
run_pipeline(db, org, principal, events, source_name)
        ├─ enforce MAX_EVENTS_PER_INGEST
        ├─ evaluate_rules(events) ──► list[Finding] (severity, MITRE, confidence, evidence)
        ├─ correlate(findings) ──► grouped by source IP (host fallback; host-only bash
        │                          evidence merges into the single IP incident on that host)
        ├─ quota check against Organisation.monthly_incident_limit (402 on exceed)
        └─ for each group:
              _build_incident()
                ├─ dedupe evidence events, compute severity/risk/confidence/MITRE
                ├─ persist Incident + IncidentEvent rows
                ├─ enrich_ips()  (AbuseIPDB, 12h in-process cache, public IPs only)
                ├─ optional draft_analyst_summary() (LLM; timeout 25s; validated JSON)
                ├─ render_report() (deterministic Markdown, always)
                ├─ meter Usage (incidents, events, LLM tokens)
                └─ audit("incident.created")
        └─ audit("ingest.completed"), commit
```

### 3.2 Approve / reject

```
POST /api/v1/incidents/{id}/approve   [owner | analyst]
  ├─ incident must belong to principal.org and be in pending_approval (else 404 / 409)
  ├─ append "## Human Approval" section to report
  ├─ set approved_by / approved_at / analyst_notes / status
  └─ audit("incident.approved" | "incident.rejected")
```

API keys act with role `analyst` for ingestion and approvals. Viewers are read-only (no approvals, no audit log, no key management).

## 4. Data model

```
organizations 1──* users
organizations 1──* api_keys
organizations 1──* incidents 1──* incident_events
                              1──* threat_intel
organizations 1──* audit_logs
organizations 1──* usage (unique org_id + month)
```

- IDs are UUID strings; timestamps are UTC.
- `incidents.status`: `open` (Low auto-open) · `pending_approval` · `approved` · `rejected` · `closed`.
- JSON columns: `source_ips`, `mitre`, `recommended_actions`, `meta`, `details`.

## 5. Security architecture (implemented)

| Layer | Control |
|---|---|
| Password storage | PBKDF2-HMAC-SHA256, 210k iterations, per-user random salt, constant-time compare |
| Sessions | HS256 JWT with `exp`, `sub`, `org`, `role`; `JWT_SECRET` from env; production warning on default secret |
| API keys | `kvch_live_` + 32 bytes urlsafe; only SHA-256 hash stored; prefix for display; revocable |
| Authorization | `Principal` dependency resolves JWT/API key; `require_role("owner", ...)` on sensitive routes |
| Tenancy | `org_id` on every tenant table; queries always filter by `principal.org_id`; 404 on mismatch |
| Input limits | 10 MB/file, 40 MB total, 20 files, 20k events/ingest, 600-char paths, 1000-char commands |
| Output hygiene | Global exception handler returns generic 500; validation errors compacted; no stack traces |
| Browser | Strict CSP (`script-src 'self'`), security headers, zero external scripts/fonts, escaped Markdown renderer |
| Rate limiting | In-memory sliding window: 30 attempts / 5 min / IP on login + signup |
| Prompt injection | Logs cleaned/truncated/JSON-encoded inside `<untrusted_data>`; system prompt treats all content as data; output validated; LLM has no tools and cannot change incident state |
| Privacy | Private/reserved IPs never sent to third parties; AbuseIPDB optional; LLM optional (deterministic-only mode is the default) |
| Audit | Signup, login, key create/revoke, ingest, incident created, approved, rejected, team member created |

## 6. Scaling plan (from pilot to 50+ MSSP tenants)

### Phase 1 — now (0–20 pilot accounts, single region `ap-south-1`)

```
Internet ──► ALB/CloudFront (TLS) ──► FastAPI container(s) ──► Postgres (RDS/Neon/Supabase)
                                            │
                                            └──► optional: OpenAI-compatible API, AbuseIPDB
```
- 1–2 small containers (0.5 vCPU / 1 GB each) behind an ALB; managed Postgres with daily backups.
- SQLite only for local dev; production uses `DATABASE_URL=postgresql+psycopg://…` (driver included).
- Approx. cloud cost: **₹6,000–12,000 / $70–150 per month** (see `docs/FINANCIALS.md`).

### Phase 2 — 20–150 accounts (100k+ incidents/month)

1. **Async job queue.** Ingest endpoint writes raw uploads to object storage (S3, SSE-KMS) and enqueues `{org_id, object_key, source_name}` on SQS/Redis. A worker pool (same image, `WORKER=1`) runs parsers/rules/enrichment/reports; API returns `202` + `ingest_job_id`. Add `GET /api/v1/jobs/{id}` for progress.
2. **Postgres hardening.** Row-level security policies keyed on `app.current_org`; per-tenant read replicas not needed initially; partition `incident_events` and `audit_logs` by month; retention policy (e.g., raw events 90 days by default, configurable per plan).
3. **Rate limiting & quotas at the edge.** Replace in-process limiter with Redis token bucket; per-API-key quotas (requests/min, events/day) enforced before parsing; plan quota checks inside the DB transaction (`SELECT … FOR UPDATE` on `usage` row).
4. **LLM cost controls.** Model routing (cheap model for summaries, premium optional), per-tenant monthly token budgets, prompt cache for static system prompt, batch enrichment, hard `max_tokens`, circuit breaker on provider errors, and BYO-key option. AI drafts remain optional.
5. **Observability.** OpenTelemetry traces per request, metrics for ingest latency p50/p95, rules evaluated, incidents created, LLM tokens and cost per incident, error rate; structured JSON logs with org_id (never raw secrets); alerts on 5xx, queue depth, LLM spend.
6. **Backups & DR.** PITR on Postgres, S3 versioning, documented RTO/RPO, quarterly restore drill.

### Phase 3 — enterprise, BYOC, 100+ accounts

- **BYOC / self-hosted deployment.** Helm chart or Terraform module deploying the same image into the customer's AWS account/VPC with their own Postgres and optional in-region LLM (Bedrock/Azure OpenAI/self-hosted). This is the main trust unlock for regulated buyers.
- **SSO/SAML + SCIM**, MFA, session management, IP allowlists.
- **Integrations (roadmap):**
  - Push: Wazuh, Elastic, Splunk HEC, Microsoft Sentinel, AWS GuardDuty/CloudTrail, GCP/Azure audit logs, syslog/webhook receiver.
  - Pull/output: Jira/ServiceNow tickets, Slack/Teams notifications, webhook callbacks.
  - Enrichment: VirusTotal, GreyNoise, AbuseIPDB bulk, GeoIP/ASN, CISA KEV/NVD.
- **Detection content pipeline.** Versioned rule packs, per-tenant custom rules (YAML editor + validation + backtest against last 30 days of events), rule-pack changelog and MITRE coverage map.
- **Accuracy flywheel.** Analyst approve/reject + editable notes + thumbs-up/down feed a labeled corpus; nightly eval runs precision/recall on real incidents; rule tuning; false-positive suppression per tenant.
- **SOC 2 Type II + ISO 27001**, pen test, SBOM, vulnerability disclosure, sub-processor list and DPAs (India DPDP Act 2023, GDPR).

## 7. Non-goals (for now)

- Being a full SIEM/log store (we integrate, we don't replace Splunk/Elastic/Sentinel).
- Autonomous response execution in customer environments. Kavach recommends and gates actions; automated remediation (firewall block, host isolation) is a later, explicitly opt-in, per-integration feature.
- LLM-as-detector or autonomous "AI SOC" marketing claims.
