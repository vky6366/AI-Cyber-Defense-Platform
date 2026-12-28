# Kavach AI — Costs, Pricing & Financial Model

> All figures are planning estimates as of December 2026 for an India-based team hosting in AWS `ap-south-1` (Mumbai). USD/INR assumed **₹86 = $1**. Re-check provider pricing before committing (LLM and cloud prices change often). Figures exclude founders' opportunity cost unless stated.

---

## 1. What it costs to start

### 1.1 One-time / setup costs

| Item | INR | USD | When |
|---|---:|---:|---|
| Company incorporation (Pvt Ltd, GST, Startup India) | ₹15,000–30,000 | $175–350 | Before first invoice |
| Domain + business email (Zoho/Google Workspace, 2 users) | ₹2,000–6,000/yr | $25–70/yr | Day 1 |
| Legal: Terms, Privacy Policy, DPA template, review | ₹25,000–60,000 | $300–700 | Before paid pilots |
| Branding/landing page (DIY, no agency) | ₹0–10,000 | $0–120 | Day 1 |
| Penetration test (before first enterprise/MSSP contract) | ₹75,000–2,00,000 | $900–2,300 | Before enterprise |
| SOC 2 Type I (compliance tool + audit) | ₹9,00,000–20,00,000 | $10,500–23,000 | After 5–10 paying clients |
| SOC 2 Type II (annual) | ₹13,00,000–35,00,000 | $15,000–40,000 | Month 12–18 |
| AWS Activate / Google for Startups / Microsoft for Startups credits | −₹85,000 to −₹85,00,000 | −$1,000 to −$100,000 | Apply on day 1 |

**To be product-demo ready and sign design partners: ₹40,000–1,00,000 (~$500–1,200) out of pocket.**
SOC 2 and the formal pen test are deliberately deferred until there is revenue/enterprise demand — do not spend ₹15–20 L before your first customer.

### 1.2 Monthly run-rate by stage

| Cost line | Stage 0: build (0 clients) | Stage 1: 5–10 pilots (<10k incidents/mo) | Stage 2: ~100 seats, 100k incidents/mo |
|---|---:|---:|---:|
| Compute (containers/EC2/Lightsail, ALB) | $0–10 | $25–50 | $200–400 |
| Managed PostgreSQL + backups | $0 (local SQLite) | $15–30 | $80–150 |
| Object storage, logs, monitoring | $0–5 | $10–25 | $60–120 |
| LLM narrative layer (optional feature) | $5–15 (dev) | $0–40 (deterministic mode = $0) | $150–450 |
| Threat intel APIs (AbuseIPDB paid tier + optional) | $0 (free 1k/day) | $0–30 | $100–250 |
| Email, CRM, error tracking, helpdesk | $0–10 | $15–40 | $120–200 |
| **Total cloud + APIs** | **$10–40** | **$65–215** | **$710–1,570** |
| **In INR** | **₹850–3,500** | **₹5,600–18,500** | **₹61,000–1,35,000** |

At Stage 2 with ~$12k–$15k MRR, COGS is ~8–12% of revenue → **gross margin ~88–92%**.

### 1.3 People costs (India, annual, fully loaded)

| Role | INR / year | USD / year | When |
|---|---:|---:|---|
| Founder / product + GTM | ₹6–12 L (lean draw) | $7k–14k | Now |
| Security engineer (detection content, IR, integrations) | ₹12–25 L | $14k–29k | Month 3–6 |
| Full-stack / platform engineer | ₹10–20 L | $12k–23k | Month 3–6 |
| GTM / SDR (outbound + pilots) | ₹5–9 L + variable | $6k–10k | Month 6+ |
| Technical writer / SOC advisor (part-time) | ₹3–6 L | $3.5k–7k | Month 6+ |

---

## 2. Unit economics of an incident

Only the optional AI-draft step costs per incident; rule detection, parsing, reporting and enrichment are flat-cost.

```
LLM cost per incident = (input_tokens / 1,000,000 × input_price_per_M)
                      + (output_tokens / 1,000,000 × output_price_per_M)
```

Kavach caps prompts at ~40 events (typically **2,500–4,000 input tokens**, **400–700 output tokens**).

| Model class | Example price (in / out per 1M tokens) | Cost per incident | Cost per 10,000 incidents |
|---|---|---:|---:|
| Deterministic only (no LLM) | — | $0.00 | $0 |
| Economy (gpt-4o-mini class) | $0.15 / $0.60 | ~$0.0010–0.0015 | $10–15 |
| Mid-tier (mini/HAIKU class) | $1.00 / $4.00 | ~$0.006–0.010 | $60–100 |
| Premium (flagship class) | $3.00 / $15.00 | ~$0.018–0.025 | $180–250 |

**Planning figure: $0.005 per incident blended** (economy default, premium optional add-on, caching, deterministic mode for bulk). AbuseIPDB is free up to 1,000 checks/day; paid tiers cover Stage 2 (budget $30–200/mo).

---

## 3. Pricing (what we charge)

Value anchor: a fully loaded L1 analyst costs **₹5–10 L/yr ($6k–12k) in India** and **$70k–100k in the US**. Kavach should cost **5–15% of one analyst seat** while saving 40–60% of triage time.

| Plan | Price | What's included | Who it's for |
|---|---|---|---|
| **Design Partner Pilot** | **Free** for first 5 partners (8 weeks) | 3 seats, 200 incidents/mo, onboarding call, weekly feedback, case-study rights | First 5 reference customers only |
| **Standard Pilot** | **₹24,999 / $299** one-time (credited to first paid month) | 8 weeks, 3 analysts, 500 incidents/mo, onboarding + sample data mapping | Evaluators |
| **Growth** | **₹24,999 / $299 per analyst seat / month** | Pooled 2,500 incidents/mo, up to 10 seats, API + console, email support, all rules | MSSPs & SMB teams (core plan) |
| **Scale** | **₹41,999 / $499 per analyst seat / month** | Pooled 10,000 incidents/mo, SSO, priority support, custom rules, BYOC option, up to 50 seats | Growing MSSPs |
| **Enterprise / MSSP** | **from ₹2,15,000 / $2,500 per month** | Up to 100,000 incidents/mo, 500 seats, self-hosted/BYOC, SLA 99.9%, DPA, dedicated onboarding, custom connectors | Large MSSPs, regulated SMBs |
| Overage | ₹2.5 / $0.03 per incident beyond pool | Auto-billed or volume packs | Guardrail against abuse |
| Custom connector / onboarding | ₹75,000–1,50,000 / $900–1,800 one-time | SIEM/ticketing integration, rule tuning | Add-on |
| Annual contracts | 2 months free (16.7% off) | Prepaid | Standard |
| BYO LLM key | 10% discount on seat price | Customer pays LLM provider directly | Privacy-sensitive buyers |

Why per-analyst seats: MSSP owners budget in analysts, it is easy to compare with salary, and it expands naturally as they add clients/analysts. Incident pools protect COGS from abuse.

### Unit economics

| Metric | Growth seat | 10-seat Growth account | Enterprise account |
|---|---:|---:|---:|
| MRR | $299 (₹25.7k) | $2,990 (₹2.57 L) | $2,500–5,000 (₹2.15–4.3 L) |
| COGS / month | ~$20–30 (₹1.7–2.6k) | ~$180–280 (₹15.5–24k) | ~$350–600 |
| Gross margin | ~90–93% | ~90–93% | ~85% |
| CAC (founder-led) | $600–1,200 | $1,000–2,000 | $3,000–6,000 |
| CAC payback | <2 months | <1 month | 2–3 months |
| LTV (24-month avg life, 90% GM) | ~$6,460 | ~$64,600 | ~$60k+ |
| LTV : CAC | 5–10× | 30×+ | 10–20× |

**Break-even intuition**
- Solo founder lean costs (~₹60–80k/mo incl. cloud, LLM, tools): **2–3 Growth seats** cover everything.
- Lean team of 4 (2 engineers, 1 GTM, founder draw ~₹4.5–5.5 L/mo ≈ $5.2–6.4k): need **~20–23 Growth seats** (or 3 Enterprise accounts) to break even.

---

## 4. Scenarios (month 12 and month 36)

Assumptions are deliberately explicit; replace with real funnel data every month.

| Scenario | Month 12 accounts / paid seats | Blended ARPU | Month-12 MRR | Month-12 ARR | Month-36 MRR (illustrative) |
|---|---|---:|---:|---:|---:|
| **Conservative** | 8 accounts / 22 seats | $280/seat | **$6,160 (₹5.3 L)** | $74k | $25k (₹21 L) |
| **Base** | 20 accounts / 70 seats + 2 Enterprise | $330/seat-equiv | **$23,100 (₹19.9 L)** | $277k | $120k (₹1.03 Cr) |
| **Aggressive** | 45 accounts / 180 seats + 6 Enterprise | $400/seat-equiv | **$75,000 (₹64.5 L)** | $900k | $360k (₹3.1 Cr) |

Base case funnel math (sanity check): 1,500 targeted outreach touches → 120 discovery calls → 30 pilots → 20 paying accounts by month 12 (≈17% pilot→paid, realistic for founder-led sales with a working product).

---

## 5. Funding ask

**Pre-seed: $300,000 / ₹2.58 Cr for 18 months** (or bootstrap via services + pilots to reach ₹3–5 L MRR first).

Use of funds:
- Engineering salaries (2 engineers): 35% — $105k
- GTM (1 sales/SDR + events + content): 20% — $60k
- Founder salaries (lean, 2 founders): 18% — $54k
- SOC 2 Type I, pen test, legal/DPA: 10% — $30k
- Cloud, LLM, intel APIs: 4% — $12k
- Travel, conferences, design partners onboarding: 6% — $18k
- Buffer: 7% — $21k

Milestones this budget should buy (month 18):
- 15–20 paying accounts, **$15–20k MRR**, net revenue retention >110%
- 3 enterprise/MSSP accounts with signed DPAs
- SOC 2 Type I complete, pen test passed
- Wazuh + Elastic + one cloud/SIEM connector shipped
- Published accuracy benchmark on real (anonymised) pilot data

**Alternative (recommended if fundraise takes time):** charge for pilots from customer #6, sell paid onboarding/custom connectors as services, and take ₹1–3 L/month in services revenue while the product subscription compounds. Services revenue also funds SOC 2 without dilution.

---

## 6. Fast cost sheet (copy into spreadsheet)

| Line | Monthly USD | Monthly INR |
|---|---:|---:|
| Hosting (containers + Postgres + ALB + storage) | 60–100 | ₹5,200–8,600 |
| LLM (economy, 10k incidents) | 10–15 | ₹860–1,290 |
| Threat intel | 0–30 | ₹0–2,600 |
| Tools (email, CRM, monitoring, helpdesk) | 25–50 | ₹2,150–4,300 |
| **COGS at 10k incidents** | **95–195** | **₹8,200–16,800** |
| Revenue at 20 Growth seats | 5,980 | ₹5.14 L |
| Gross margin | ~97% at this scale | — |
