# Kavach AI — Go-To-Market Playbook

## 1. What we are selling (one sentence)

**Kavach AI is the Tier-1 SOC analyst for MSSPs and SMB security teams: deterministic detections, evidence-backed incident reports and human-approved response recommendations — in minutes, at 5–15% of the cost of a junior analyst.**

We do **not** sell "autonomous AI security" or a SIEM replacement. We sell **faster, auditable first-pass triage** that plugs into the logs and tools a team already has.

## 2. Ideal Customer Profiles (ICP)

### Primary ICP: small & mid-size MSSPs (best first market)
- 5–50 analysts; serves 10–200 SMB clients; based in India, APAC, Middle East (timezone-friendly); uses Wazuh/Elastic/Splunk/Sentinel or a mix.
- Symptoms: L1 analysts drowning in repetitive triage, high attrition, onboarding a new client takes weeks, margins squeezed by fixed-price contracts, clients asking for better reports.
- Economic buyer: founder/CEO or VP Delivery. Champion: SOC manager / L1-L2 lead. User: L1 analyst.

### Secondary ICP: SMB security & IT teams (50–500 employees)
- Regulated or compliance-driven (fintech, healthtech, SaaS, e-commerce, professional services); needs cyber-insurance evidence, SOC 2/ISO/HIPAA/DPDP audit trails; has 1–5 security/IT staff and no 24×7 SOC.
- Economic buyer: CTO/CISO/IT head. User: sysadmin / IT security engineer.

### Not our customer (yet)
- Enterprises with mature 100+ analyst SOCs and existing AI copilots — long sales cycles, heavy procurement; revisit after SOC 2 Type II and SSO.
- Teams with no logs or no willingness to share even sanitised log samples.

## 3. Positioning & messaging

| Persona | Pain | Message | Proof |
|---|---|---|---|
| MSSP owner | L1 cost + attrition + margin | "Cut L1 triage time 40–60% without adding headcount. Every incident comes with evidence your client can audit." | Time-to-triage metric from pilot, sample report |
| SOC manager | Alert fatigue, inconsistent reports | "Deterministic rules you can tune, plus a report your analysts can edit and defend line by line." | 11 built-in rules, YAML rule packs, evidence timeline, MITRE mapping |
| L1 analyst | Repetitive log reading | "Get a timeline, MITRE mapping, playbook steps and a draft summary in under a minute. You stay in control of every approval." | Live demo on their logs |
| SMB IT head | No 24×7 team, audit pressure | "Upload your logs or push via API; get an investigation-ready incident report in minutes. No SIEM / no LLM key required." | Deterministic mode works with zero AI cost; self-host option |

### Differentiation (be honest on calls)
1. **Rules decide, AI writes.** Detections are deterministic and tested (13/13 eval, 0 benign false positives). LLM is optional and never gates a threat. Competitors lead with "GPT finds threats".
2. **Evidence-first.** Every incident links claims to matched raw events and MITRE techniques. Reports are defensible in audits and client reviews.
3. **Human-in-the-loop built in.** Analyst approval with notes, status guardrails and a full audit log.
4. **Priced for MSSPs & SMBs.** ₹24,999/$299 per analyst seat vs enterprise AI SOC platforms that cost 10–50× more.
5. **Deployable in your region/VPC.** India data residency (DPDP Act 2023), BYOC/self-host, bring-your-own LLM key, deterministic mode with zero external calls.
6. **Fast to value.** Sign up, upload logs or call the API, get an incident in minutes — no 8-week SIEM integration project.

## 4. Pricing sheet (customer-facing)

| Plan | Price | Included |
|---|---|---|
| Design partner pilot (first 5 only) | Free, 8 weeks | 3 seats, 200 incidents/mo, onboarding, feedback loop, case-study rights |
| Standard pilot | ₹24,999 / $299 one-time (credited to first month) | 8 weeks, 3 analysts, 500 incidents/mo |
| **Growth** | **₹24,999 / $299 per analyst seat/month** | Pooled 2,500 incidents/mo, up to 10 seats, console + API, all rules, email support |
| **Scale** | **₹41,999 / $499 per analyst seat/month** | Pooled 10,000 incidents/mo, SSO, custom rules, priority support, BYOC, up to 50 seats |
| Enterprise / MSSP | from ₹2,15,000 / $2,500 per month | 100k incidents/mo, 500 seats, self-hosted, SLA, DPA, dedicated onboarding |
| Add-ons | Custom connector ₹75,000–1,50,000 one-time; annual = 2 months free; overage ₹2.5/$0.03 per incident | |

**Never discount without removing scope** (seats, incidents, onboarding). Offer annual prepay instead of cutting price.

## 5. Channels

1. **Founder-led outbound (primary).** LinkedIn Sales Navigator + authenticated email; 30–50 personalised touches/day. Target job titles: "Founder", "CEO", "SOC Manager", "VP Security Operations", "Director MSSP".
2. **Warm communities.** Local BSides, OWASP chapters, ISACA/ISC2 chapter meetups, Wazuh/Elastic/Splunk user groups, cloud security meetups, startup accelerators. Offer a 20-minute live "bring your own logs" clinic.
3. **Open-source lead magnet.** Publish a free Kavach rule pack / connector (Wazuh → Kavach, Sigma → YAML converter, `curl` forwarder) with the hosted product as the easy upgrade.
4. **Partners.** MSPs/VARs, VAPT/audit firms, cyber-insurance brokers, virtual CISO firms — 20% recurring referral fee or white-label under MSSP brand.
5. **Marketplaces & startup programs.** AWS Marketplace listing (later), AWS Activate, Google for Startups, Microsoft for Startups, India accelerator programs (T-Hub, C3i, YC/techstars when ready).
6. **Content.** One flagship asset: "State of L1 Triage" benchmark with anonymised metrics from pilots; short teardowns of real attack patterns mapped to MITRE (no customer data).

## 6. First 10 clients — 90-day plan

### Days 1–30: sharpening + list building
- Finalise ICP: pick ONE segment (e.g., "15–50 analyst MSSPs in India/Middle East serving BFSI & healthcare SMBs").
- Build list of 300 target accounts with named buyer + contact.
- Publish landing page with "Book a 20-min bring-your-own-logs demo" and the sample report.
- Create collateral: 1-page pilot offer (`docs/PILOT_OFFER.md`), 5-slide deck, 90-second demo video, sample incident report PDF.
- Start 25 outreach touches/day; book 10 demos; run 5 free "log teardown" sessions on **their** logs (sanitised) and send back the incident report within 24h.
- Sign 2 design partners (free 8 weeks) with DPA + success metrics.

### Days 31–60: prove value in pilots
- Onboard 5 design partners total. Weekly 30-min check-in; track triage minutes/alert, % incidents auto-drafted, false positives, analyst adoption.
- Ship 2 integrations that block adoption (e.g., Wazuh/Syslog webhook + PDF/email report export) and 3–5 new rules from real logs.
- Publish first mini case study (with permission) and a public detection-accuracy benchmark.
- Convert first pilot to paid Growth plan (target: 2 paying by day 60).

### Days 61–90: repeatable sales
- Standardise the 8-week pilot with a paid Standard Pilot price; no more free pilots after the first 5.
- Start partner conversations with 5 MSPs/VAPT firms.
- Target: **10 signed pilots, 3–5 paying accounts, ₹1–2 L MRR (~$1.2–2.5k)** and 2 written testimonials.
- Decide on fundraise vs. bootstrap based on pipeline conversion.

## 7. Outreach scripts

### Cold email — MSSP founder (v1)
**Subject:** L1 triage reports for {{Company}} in minutes

> Hi {{First name}},
>
> I'm Harsh, founder of Kavach AI. We built an AI Tier-1 analyst for MSSPs: it ingests SSH/web/Windows-style logs, runs deterministic detections, and produces an evidence-backed incident report with MITRE mapping and recommended actions — in under a minute. Your analyst reviews and approves; every claim links to the raw log line.
>
> We're onboarding 5 design partners. Send us a sanitised log sample from one client and we'll return a sample incident report within 24 hours — no call, no integration needed.
>
> Worth a look?
>
> Harsh Ranawat, Founder — Kavach AI
> {{calendar link}}

### Follow-up (day 4)
**Subject:** Re: L1 triage reports for {{Company}}

> Quick follow-up with a 40-second example: {{link to video}}. If you share one `auth.log` or access log sample, I'll send back the full incident report. If not relevant, just reply "no" and I'll close the loop.

### Cold email — SMB IT head
**Subject:** Incident-ready reports from logs you already have

> Hi {{First name}}, most 50–500 person companies have logs but no 24×7 SOC. Kavach AI turns your SSH/web/app logs into an investigation-ready incident report — evidence timeline, MITRE mapping, remediation steps — in minutes. Works with an API key and no SIEM project. Pilot is $299 for 8 weeks, credited if you continue. Want me to run a sample from your logs?

### LinkedIn connection note (≤300 chars)
> Hi {{Name}} — I'm building Kavach AI, an evidence-first Tier-1 SOC analyst for MSSPs (deterministic detections + AI-drafted reports, human-approved). We're picking 5 design partners. Would love to run a free report on one of your client's log samples.

### Discovery call questions (20 min)
1. How many alerts/incidents does your L1 team triage per week, and what % turn out to be noise?
2. Walk me through what an L1 analyst does from alert to closed ticket. Where does time go?
3. Which log sources / SIEM / ticketing tools are in the path?
4. What does a client-ready incident report look like today? How long does it take?
5. What would need to be true for you to try a tool on 1 client for 8 weeks?
6. Data constraints: where can logs live, who must approve sharing/piloting?
7. Budget owner and timeline for new tooling?

### Pilot close
> "Here's what I propose: an 8-week pilot on one client or one log stream. Success criteria: (1) Kavach produces reports for ≥80% of the incidents we send, (2) your analysts rate the reports 4+/5 for usefulness, (3) measured triage time drops ≥40%. If we hit them, we move to Growth at ₹24,999 per analyst seat/month. If not, you walk with the reports and no invoice."

## 8. Objection handling

| Objection | Response |
|---|---|
| "We already use Microsoft Security Copilot / SentinelOne AI / Elastic AI." | "Great — those help inside their stack and are priced for enterprise seats. Kavach sits on top of your existing logs, is deterministic and evidence-first, and costs 5–15% of an analyst. Run it on one client alongside and compare report quality." |
| "We can't send client logs to a third party." | "Understood. Options: sanitised sample first; deterministic-only mode with zero LLM calls; or BYOC/self-hosted inside your AWS/VPC. We never send private IPs to external intel." |
| "How accurate is the AI?" | "The LLM never decides detections. Rules fire on deterministic patterns and we publish our eval: 13/13 labeled cases, 100% technique recall, 0 benign false positives. Every finding shows the raw evidence so your analyst verifies in seconds." |
| "Too expensive." | "Compare to one L1 seat: ₹5–10 L per year in India. One Growth seat is ₹3 L per year and targets 40–60% of that person's repetitive triage. Start with the $299 pilot, credited if you continue." |
| "We'll build it in-house with ChatGPT." | "The LLM prompt is the easy 10%. The hard parts are tenancy, audit trails, prompt-injection hardening, deterministic detection coverage, safe playbooks and the report formats your clients accept. Start with our pilot and use the saved months to focus on your clients." |
| "No bandwidth for integration." | "No integration required: upload a file or POST logs to the API with one key. First value in <15 minutes. Custom SIEM connectors are an add-on if you scale." |

## 9. Funnel & KPI targets (first 6 months)

| Stage | Monthly target (months 2–3) | Monthly target (months 4–6) |
|---|---|---|
| Targeted outreach touches | 500 | 800 |
| Reply rate | 6–10% | 8–12% |
| Discovery calls | 15–25 | 25–40 |
| Pilots started | 3–5 | 4–6 |
| Pilot → paid conversion | — (free design partners) | 40–50% |
| Paying accounts (cumulative) | 2–3 | 8–12 |
| Paid seats (cumulative) | 5–8 | 20–35 |
| MRR (cumulative) | ₹1–2 L ($1.2–2.3k) | ₹5–9 L ($5.8–10.5k) |
| Pilot success metric | triage time −40%, report rating ≥4/5 | same + NRR >100% |

## 10. Sales assets checklist

- [x] Working product + demo (`kavach`, sample attack, `/docs`)
- [x] One-page pilot offer (`docs/PILOT_OFFER.md`)
- [x] Pitch deck (`deck/index.html`, `docs/PITCH_DECK.md`)
- [x] Security overview (`docs/SECURITY.md`)
- [x] Landing website with pricing, FAQ, self-serve signup and demo-request form (`/`)
- [x] Client-branded PDF report export + expiring share links (can be used as sample report)
- [ ] 90-second product video + 5-slide teaser PDF
- [ ] Sample incident report PDF exported from a realistic pilot-like dataset
- [ ] DPA + pilot agreement template (lawyer-reviewed)
- [ ] CRM pipeline (HubSpot free / Zoho) + outreach sequences
- [ ] Case study template + benchmark report
