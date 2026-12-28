# Kavach AI — Pitch Deck (15 slides)

> A visual version of this deck is in [`deck/index.html`](../deck/index.html) — open it in a browser (←/→ to navigate, print to PDF).

---

## Slide 1 — Cover

**Kavach AI**
_The Tier-1 SOC analyst that shows its work._

Evidence-first AI triage for MSSPs and SMB security teams.

**Harsh Ranawat — Founder** · December 2026 · Pre-seed

_Speaker notes: One line — "We turn raw logs into defensible, evidence-backed incident reports in minutes, and we never let the AI guess whether something is a threat."_

---

## Slide 2 — The Problem

**Tier-1 security triage is expensive, repetitive and hard to trust.**

- MSSPs and SMB teams drown in L1 work: reading logs, correlating events, writing client-ready reports.
- Every alert needs a **defensible, evidence-backed answer** — "the AI said benign" is not good enough after a breach.
- An L1 analyst costs **₹5–10 lakh/year in India** and **$70–100k/year in the US**, and L1 attrition is relentless.
- Existing "AI SOC" platforms are priced and built for enterprises, not 5–50 analyst MSSPs.

_Footnote: Validate/replace market stats with latest ISC2 Workforce Study, vendor pricing pages and your own pilot data before an investor meeting._

---

## Slide 3 — Why Now

- **LLMs make structured narrative cheap** — but "AI detects threats" is untrusted without deterministic evidence.
- **Compliance pressure is rising:** DPDP Act 2023, SOC 2, HIPAA and cyber-insurance questionnaires demand audit-ready incident reports.
- **MSSPs are margin-squeezed** by fixed-price contracts and rising analyst costs — leverage is urgent.
- **Regional gap:** India/APAC SMBs need affordable, data-resident security operations; incumbents are US-priced and enterprise-first.

---

## Slide 4 — The Solution

**Kavach AI: a Tier-1 analyst in a box.**

1. **Ingest** existing logs — SSH auth.log, Apache/Nginx access.log, bash history, JSON via API. No SIEM project.
2. **Detect deterministically** — Sigma-style rules, MITRE ATT&CK mapping, evidence captured per finding.
3. **Enrich & explain** — IP reputation, playbooks, executive summary, timelines, optional AI analyst draft.
4. **Human approves** — analyst reviews evidence, approves or rejects with notes; full audit trail.

> **Rules decide. AI writes. Analysts approve.**

---

## Slide 5 — Product Live Today

**Already built and working (v0.2, Dec 2026):**

- Multi-tenant workspaces · JWT + hashed API keys · roles (owner/analyst/viewer) · seat limits · audit log · usage quotas.
- 11 deterministic detection rules · 9 MITRE techniques · 4 log formats · incident correlation · cached enrichment · response playbooks.
- Web console, REST API, OpenAPI docs, Docker image, Postgres 16 Compose, CI workflow.
- **27 automated tests passing.**
- **Detection eval: 13/13 labeled cases · 100% technique recall · 0 benign false positives.**
- 90-second demo: sign up → run sample attack → Critical incident with evidence → approve.

---

## Slide 6 — How It Works

```
Logs / API ─► Parsers ─► Rule engine ─► Correlate ─► Enrich (optional)
                                │                         │
                                ▼                         ▼
                        Deterministic report ◄── Optional AI analyst draft
                                │              (never decides detections)
                                ▼
                     Analyst approval ─► Audit log + usage metering
```

- **LLM safety:** log data is sanitised, truncated, JSON-encoded and treated as untrusted; prompt injection cannot suppress a detection.
- **Zero external calls** in deterministic mode; private IPs never leave the system.
- Scale path: queue + workers → Postgres RLS/partitioning → SSO/SIEM connectors → BYOC.

---

## Slide 7 — Who Pays

| Role | Who | What they buy |
|---|---|---|
| **Primary — Economic buyer** | MSSP founder / VP Delivery (5–50 analysts, 10–200 SMB clients) | L1 leverage, faster client onboarding, better reports, margin |
| Champion | SOC manager / L1–L2 lead | Consistent triage, tunable rules, defensible reports |
| User | L1 analyst | Timeline, MITRE, playbook, draft summary in under a minute |
| Secondary buyer | SMB CTO / CISO / IT head (50–500 employees, regulated) | Audit-ready incident reports without a 24×7 SOC |

**Beachhead:** India + Middle East + APAC MSSPs serving BFSI, healthcare and SaaS SMBs.
**Not yet:** 100+ analyst enterprise SOCs with existing AI copilots.

---

## Slide 8 — Why We Win

| Kavach AI | Typical "AI SOC" alternative |
|---|---|
| **Rules decide**, AI only writes the narrative | LLM asked to detect threats |
| **Every claim links to raw evidence** + MITRE | Opaque summary / alert score |
| **Testable accuracy** (13/13 eval, 0 benign FP) | Unverifiable accuracy claims |
| **₹24,999 / $299 per analyst seat/month** | Enterprise-priced suites, 10–50× more |
| **India data residency, deterministic mode, BYOC, BYO LLM key** | US cloud, mandatory data sharing |
| **First incident in <15 minutes** | Weeks of SIEM integration |

**Moat over time:** labeled pilot feedback + rule packs + connectors + MSSP workflow lock-in + compliance certifications.

---

## Slide 9 — Business Model

**Per-analyst-seat SaaS with a pilot wedge.**

| Plan | Price | Included |
|---|---|---|
| Design partner pilot (first 5) | Free, 8 weeks | 3 seats, 200 incidents/mo, case-study rights |
| Standard pilot | ₹24,999 / $299 one-time (credited) | 8 weeks, 3 analysts, 500 incidents/mo |
| **Growth** | **₹24,999 / $299 per analyst seat/month** | 2,500 incidents/mo pooled, up to 10 seats |
| **Scale** | **₹41,999 / $499 per analyst seat/month** | 10,000 incidents/mo pooled, SSO, custom rules, BYOC |
| Enterprise / MSSP | from ₹2,15,000 / $2,500 per month | 100k incidents, 500 seats, SLA, DPA, self-hosted |

- Annual: 2 months free · Overage: ₹2.5 / $0.03 per incident · Custom connectors: one-time add-on.
- **Unit economics:** ~90–93% gross margin · COGS ~$20–30 per seat/month · CAC payback <2 months · LTV:CAC 5–10× (founder-led).

---

## Slide 10 — Go-To-Market

**Land with a 20-minute "bring your own logs" teardown. Expand seat by seat inside MSSPs.**

- **Phase 1 (now):** 5 design partners via founder-led LinkedIn/email outreach; free 24-hour report on a sanitised log sample.
- **Phase 2 (day 30–60):** convert to paid pilots ($299, credited); weekly reviews; ship the connectors that block adoption.
- **Phase 3 (day 60–90):** standard paid pilot; partner with MSPs/VAPT firms; open-source lead magnets (Wazuh forwarder, Sigma converter).
- **Early targets:** month 3 → 3–5 paying accounts, ₹1–2 L MRR; month 12 base case → 20 accounts / 70 seats, **$23k MRR ($277k ARR)**.
- Channels: security meetups/BSides, Wazuh/Elastic communities, AWS Activate, accelerators.

---

## Slide 11 — Market

**Bottom-up, wedge-first sizing (assumptions to validate):**

- India + Middle East + APAC target MSSPs: **~1,500 firms** with 5–50 analysts.
- Average adoption: **12 analysts × $299/month × 12 = ~$43k ARR per account**.
- Serviceable wedge: 1,500 × $43k ≈ **$65M ARR**.
- Plus direct SMB teams and global MSSPs → **TAM > $1B**.
- Strategic expansion: connectors, enterprise/BYOC, reseller partners, white-label for MSSPs.

_Speaker notes: Be explicit that this is a bottom-up hypothesis; the first 10 customer conversations are how we validate it._

---

## Slide 12 — Traction & Roadmap

**Built (Dec 2026)**
- v0.2 product shipped: multi-tenant backend, web console, 11 rules, enrichment, reports, HITL approvals, audit, quotas, tests, eval, Docker, CI, docs.

**Next 90 days**
- 5 design partners → 3–5 paying accounts; Wazuh/Syslog webhook + PDF export; first case study; 2 new connectors.

**Next 6–12 months**
- Async queue + workers, SSO, 5 SIEM/ticketing connectors, SOC 2 Type I, pen test, 20 paying accounts.

**To fill in:** pilot LOIs, MRR, testimonials, design-partner logos — update after every pilot review.

---

## Slide 13 — Team

- **Harsh Ranawat — Founder.** Product, security engineering and GTM. Built v0.2 end-to-end (parsers, rule engine, multi-tenant API, console, tests, eval).
- **Hiring first:** Security engineer (detection content / IR / integrations) · GTM associate.
- **Advisors to recruit:** MSSP founder, CISO/SOC lead, compliance advisor.
- **Operating base:** India, AWS `ap-south-1`, DPDP-ready architecture.

_Speaker notes: Add any co-founder, advisor or pilot-customer names as they join._

---

## Slide 14 — Financials & Ask

**Raising $300,000 / ₹2.58 Cr pre-seed for 18 months.**

| Use of funds | % | USD |
|---|---:|---:|
| Engineering (2 engineers) | 35% | $105k |
| GTM (sales/SDR, events, content) | 20% | $60k |
| Founder salaries (lean) | 18% | $54k |
| SOC 2 Type I, pen test, legal/DPA | 10% | $30k |
| Cloud, LLM, intel APIs | 4% | $12k |
| Travel & design-partner onboarding | 6% | $18k |
| Buffer | 7% | $21k |

**Month-18 milestones:** 15–20 paying accounts · $15–20k MRR · 3 enterprise/MSSP accounts · SOC 2 Type I · 5 connectors.
**Base-case month 12:** 20 accounts / 70 seats → $23k MRR / $277k ARR.

---

## Slide 15 — Vision & Ask

**Every SMB and MSSP deserves a Tier-1 SOC analyst that shows its work.**

- **Try it now:** upload a sanitised log sample → evidence-backed incident report in minutes.
- **Partners:** we are selecting 5 design partners for an 8-week pilot.
- **Investors:** pre-seed $300k / ₹2.58 Cr to reach 20 paying accounts and $20k MRR in 18 months.

**Harsh Ranawat — Founder, Kavach AI** · hj@kavach.ai (placeholder) · kavach.ai (placeholder)
