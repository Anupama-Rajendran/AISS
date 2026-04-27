# 🛡️ AI Scam Shield

## Product Specification Document

**Version:** 1.0 | **Date:** April 2026 | **Status:** Capstone Project

---

## Quick Stats

| Build Timeline | Architecture        | Platforms                        | Capstone Score |
| -------------- | ------------------- | -------------------------------- | -------------- |
| 10 Days        | 3-Agent AI Pipeline | Chrome Extension + Web App + API | 30/30          |

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Product Overview](#2-product-overview)
3. [Core Features](#3-core-features)
4. [Multi-Agent AI Architecture](#4-multi-agent-ai-architecture)
5. [Technology Stack](#5-technology-stack)
6. [Data Sources for RAG](#6-data-sources-for-rag)
7. [10-Day Development Plan](#7-10-day-development-plan)
8. [Scam Report Output Schema](#8-scam-report-output-schema)
9. [Non-Functional Requirements](#9-non-functional-requirements)
10. [Risks & Mitigations](#10-risks--mitigations)
11. [Success Metrics](#11-success-metrics-demo-day)
12. [Future Roadmap](#12-future-roadmap-post-capstone)
13. [Competitive Landscape](#appendix-competitive-landscape)

---

## 1. Executive Summary

AI Scam Shield is a **multi-agent, RAG-powered scam detection platform** that protects everyday users and enterprise clients from phishing links, fraudulent emails, scam SMS messages, and deceptive websites — in real time.

> **Problem:** Global scam losses exceeded $1 trillion in 2023. Existing tools only block _known_ threats using static blocklists. They cannot detect brand-new scams, explain why something is dangerous, or educate users.

> **Solution:** A Chrome browser extension + web dashboard powered by a 3-agent AI pipeline — an **Analyzer Agent** that dissects content, a **RAG Verification Agent** that cross-references live scam databases, and an **Explainer Agent** that generates plain-English scam reports with confidence scores.

> **Key Differentiator:** AI Scam Shield doesn't just say _"BLOCKED"_ — it says _"Here's exactly why this is a scam, here's the evidence, and here's what you should do."_

---

## 2. Product Overview

### 2.1 Vision

To be the most intelligent, explainable, and accessible scam protection tool for individuals and enterprises — going beyond blocklists to deliver AI-reasoned threat intelligence that educates users while protecting them.

### 2.2 Target Users

| User Segment             | Pain Point                             | How Shield Helps                                        |
| ------------------------ | -------------------------------------- | ------------------------------------------------------- |
| Everyday consumers       | Can't tell real from fake links/emails | Real-time browser warnings + plain-English explanations |
| Elderly & non-tech users | Most vulnerable to scams               | Simple confidence score + one-click analysis            |
| Small businesses         | Employee phishing attacks              | Email scanner API for internal tools                    |
| Banks & fintechs (B2B)   | Customer fraud protection at scale     | Enterprise API with bulk URL/email analysis             |
| Developers               | Need scam detection in their apps      | REST API with structured JSON threat reports            |

### 2.3 What Makes It Unique vs Antivirus

| Capability                       | Traditional Antivirus | AI Scam Shield  |
| -------------------------------- | --------------------- | --------------- |
| Catches known threats            | ✅                    | ✅              |
| Catches NEW zero-day scams       | ❌                    | ✅              |
| Explains WHY it's a scam         | ❌                    | ✅              |
| Analyzes email/SMS text          | ❌ Limited            | ✅ Core feature |
| Understands context & intent     | ❌                    | ✅              |
| Confidence scoring with evidence | ❌ Binary block/allow | ✅ 0–100 score  |
| Educates the user                | ❌                    | ✅              |
| Adapts to new scam types         | ❌ Manual updates     | ✅ RAG-powered  |

---

## 3. Core Features

### 3.1 Chrome Browser Extension

- **Link Scanner** — Real-time URL scanning on every page visit
- **Pre-click Warnings** — Visual overlay on suspicious links _before_ the user clicks
- **Trust Badge** — Scam confidence score (0–100) shown on every site
- **Instant Analysis** — One-click deep analysis opens full report in side panel
- **Form Guard** — Highlights phishing forms before the user enters data

### 3.2 Web Dashboard — Paste & Analyze

- **Universal Input** — Paste any URL, email body, or SMS text for deep AI analysis
- **Scam Report** — Full structured report with evidence, citations, and confidence score
- **Scan History** — Searchable log of all past scans with threat trend charts
- **Threat Feed** — Community-reported scam feed powered by RAG over live databases
- **B2B Portal** — Enterprise portal for bulk upload and API key management

### 3.3 REST API

- **Endpoints** — Analyze URLs, emails, and SMS text programmatically
- **Response Format** — Structured JSON with threat category, confidence score, and evidence
- **Webhooks** — Real-time alerts on high-confidence threats
- **Pricing Tiers** — Rate-limited free tier + paid enterprise plans

---

## 4. Multi-Agent AI Architecture

The core intelligence is a **5-stage pipeline** where each stage has a distinct role. The pipeline is designed with a **recall-first principle**: catching every scam matters more than avoiding every false alarm.

```
User Input (URL / Email / SMS)
         │
         ▼
┌─────────────────────┐
│  PreScreener (SLM)  │  ← TF-IDF + structural features, <50ms local
│                     │    95% confidence threshold → skip Claude
└─────────┬───────────┘
          │ UNCERTAIN / LIKELY_SCAM (or any URL with path/query)
          ▼
┌─────────────────────┐
│   Analyzer Agent    │  ← Rule-based extraction + Claude reasoning
│   (Claude)          │    → red flags, hypothesis, scam category
└─────────┬───────────┘
          │ Feature Set + Initial Hypothesis
          ▼
┌─────────────────────────┐     ┌──────────────────────────┐
│  RAG Verification Agent │────▶│  ChromaDB                │
│  (Claude)               │     │  URLhaus / UCI SMS /      │
└─────────┬───────────────┘     │  SpamAssassin (2,263 docs)│
          │ Verified Evidence   └──────────────────────────┘
          ▼
┌─────────────────────┐
│   Explainer Agent   │  ← Synthesises final user-facing report
│   (Claude)          │    Grounds explanation in RAG evidence
└─────────┬───────────┘
          │
          ▼
┌─────────────────────┐
│   Judge Agent       │  ← LLM-as-a-Judge calibration review
│   (Claude)          │    Catches underconfidence, vague wording
└─────────┬───────────┘
          │
          ▼
   Scam Report JSON
```

### Agent Details

| Agent | Role | Input | Output | Tech |
|---|---|---|---|---|
| PreScreener | Fast local classifier routes traffic before Claude | Raw content | SAFE / UNCERTAIN / LIKELY_SCAM | TF-IDF + stacked LogisticRegression |
| Analyzer Agent | Extracts features, red flags, initial threat hypothesis | Raw URL / email / SMS | Structured feature set + hypothesis | Claude API + regex extractors |
| RAG Verification Agent | Corroborates Analyzer flags against scam databases | Feature set + RAG docs | Verified evidence + source citations | ChromaDB + sentence-transformers |
| Explainer Agent | Synthesises plain-English report grounded in RAG evidence | Evidence from all agents | Scam Report JSON + explanation | Claude API with structured output |
| Judge Agent | Reviews report for calibration, consistency, clarity | Full report | Approved or corrected report | Claude API |

### Key Architectural Decision: Recall-First Design

> The system is designed to **prioritise recall over precision**. The cost of a missed scam (financial loss, identity theft — often irreversible for elderly users) vastly exceeds the cost of a false alarm (minor inconvenience).

### Skeptic Pass — Label, Not Suppressor

> When the RAG Verification Agent finds no database records, the system sets a **Skeptic Pass** flag. In the **current design (V2)**, this flag appears in the explanation as context — it does **not** lower the threat level. Strong structural red flags (typosquatted domain, IP-based host, credential-harvesting path) are valid evidence regardless of whether the URL has been logged in a database yet.

### RAG Design Evolution

The RAG component underwent a significant redesign after RAGAS automated evaluation revealed a flaw in the original approach:

| | V1 — RAG as Gatekeeper (original) | V2 — RAG as Corroboration (current) |
|---|---|---|
| No RAG match | Skeptic Pass → confidence capped LOW/MEDIUM | Threat level unchanged — structural flags stand |
| Novel phishing URL result | MEDIUM 45/100 | CRITICAL 92/100 |
| Design priority | Precision — avoid false alarms | Recall — catch every scam |
| RAG's role | Detection gatekeeper | Confirmation + citation layer |
| PreScreener threshold | 90% | 95% |

> **What RAGAS revealed:** Faithfulness score of 0.47 showed Claude was reasoning from its own training knowledge, not from retrieved RAG documents — RAG was not the primary detector. Redesigning RAG as a corroboration layer (Claude detects; RAG confirms and cites) aligned the system with its actual behaviour and core mission.

---

## 5. Technology Stack

| Layer                | Technology                                | Purpose                                        |
| -------------------- | ----------------------------------------- | ---------------------------------------------- |
| LLM / AI             | Claude API (claude-sonnet-4)              | Analyzer + Explainer agents, structured output |
| RAG / Embeddings     | ChromaDB or FAISS                         | Scam knowledge base vector search              |
| Scam Data Sources    | PhishTank API, UCI SMS Spam, SpamAssassin | Ground truth for RAG verification              |
| Backend              | FastAPI (Python)                          | Agent orchestration, REST API endpoints        |
| Frontend / Dashboard | React + TailwindCSS                       | Web dashboard and scan history UI              |
| Browser Extension    | Manifest V3 (Chrome Extension)            | Real-time page scanning and overlays           |
| Database             | PostgreSQL                                | User accounts, scan history, API keys          |
| Auth                 | JWT + OAuth2                              | User authentication, enterprise SSO            |
| Deployment           | Docker + Railway / Render                 | Backend hosting                                |
| Extension Store      | Chrome Web Store                          | Distribution                                   |

---

## 6. Data Sources for RAG

| Dataset            | Type                    | Size           | Access           | Used For            |
| ------------------ | ----------------------- | -------------- | ---------------- | ------------------- |
| PhishTank          | Phishing URLs           | 1M+ entries    | Free API         | URL verification    |
| UCI SMS Spam       | Spam text messages      | 5,574 messages | Public (Kaggle)  | SMS analysis        |
| SpamAssassin       | Spam emails             | 6,000+ emails  | Public (Apache)  | Email analysis      |
| URLhaus (abuse.ch) | Malware URLs            | 200K+ entries  | Free API         | Malware detection   |
| FTC Scam Reports   | Scam scripts & patterns | Ongoing        | Public (FTC.gov) | Pattern matching    |
| ScamWatch (ACCC)   | Reported scam content   | Ongoing        | Public           | Emerging scam types |

### Safety Note for Testing

> Never visit live phishing URLs directly in your browser. Use PhishTank URLs as **string inputs** to your agent pipeline, test in an isolated VM, or use screenshots of scam pages for the demo.

---

## 7. 10-Day Development Plan

| Day    | Focus                                                            | Deliverable              | Priority    |
| ------ | ---------------------------------------------------------------- | ------------------------ | ----------- |
| Day 1  | Project setup, API keys, repo scaffold, FastAPI skeleton         | Running backend skeleton | 🔴 Critical |
| Day 2  | Analyzer Agent — URL/email/SMS feature extraction pipeline       | Working Analyzer Agent   | 🔴 Critical |
| Day 3  | RAG setup — ingest PhishTank + UCI datasets into ChromaDB        | RAG verification working | 🔴 Critical |
| Day 4  | RAG Verification Agent + Explainer Agent + agent orchestration   | Full 3-agent pipeline    | 🔴 Critical |
| Day 5  | Web dashboard — paste & analyze UI, scam report display          | Working web app          | 🔴 Critical |
| Day 6  | Chrome extension — link scanner + warning overlays + trust badge | Working extension        | 🟠 High     |
| Day 7  | User auth + scan history dashboard + confidence score charts     | Auth + history           | 🟠 High     |
| Day 8  | REST API documentation + enterprise bulk analysis endpoint       | Public API               | 🟡 Medium   |
| Day 9  | Testing, edge cases, false positive tuning, bug fixes            | Stable build             | 🟠 High     |
| Day 10 | UI polish, demo script, slide deck, rehearsal                    | Presentation-ready       | 🔴 Critical |

---

## 8. Scam Report Output Schema

Every analysis produces a structured JSON report:

```json
{
  "threat_level": "HIGH",
  "confidence_score": 91,
  "scam_category": "Phishing / Credential Theft",
  "summary": "This URL mimics a PayPal login page to steal user credentials.",
  "red_flags": [
    "Misspelled domain (paypa1.com vs paypal.com)",
    "HTTP not HTTPS — no SSL certificate",
    "Lookalike logo and UI cloned from PayPal",
    "Domain registered 2 days ago"
  ],
  "verified_sources": [
    "PhishTank entry #4821093",
    "URLhaus malware entry — reported 14 hours ago",
    "FTC phishing pattern match — credential harvest template"
  ],
  "recommended_action": "Do not click. Do not enter any information. Report to your email provider.",
  "plain_english": "This is a fake PayPal website designed to steal your username and password. It looks real but the web address is slightly different from the real PayPal site. If you entered your details, change your password immediately.",
  "agent_reasoning": {
    "analyzer": "Domain lookalike detected. Credential form present. SSL absent.",
    "rag_verification": "Matched 3 entries in PhishTank. URLhaus confirms active malware.",
    "explainer": "High confidence. Multiple independent sources confirm phishing."
  },
  "scan_timestamp": "2026-04-17T10:32:00Z"
}
```

---

## 9. Non-Functional Requirements

| Requirement | Target | Notes |
|---|---|---|
| Response Time (PreScreener fast-path) | < 50ms | Safe root domains bypass Claude entirely |
| Response Time (Full Claude pipeline) | 30–50 seconds | 4 sequential Claude + 1 Judge agent calls |
| Recall (True Positive Rate) | Maximised | Primary metric — missing a scam is unacceptable |
| False Negative Rate | Minimised | Novel scams caught via structural analysis even before DB logging |
| False Positive Rate | Acceptable trade-off | Tolerated if recall is maintained |
| API Uptime | 99.5% | For enterprise reliability |
| Data Privacy | No PII stored | Scanned content not logged after analysis |
| Browser Compatibility | Chrome 110+ | Manifest V3 requirement |
| PreScreener safe threshold | 95% confidence | Raised from 90% — fewer borderline safe fast-paths |

---

## 10. Risks & Mitigations

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| LLM hallucination on scam reasoning | Medium | High | LLM-as-a-Judge reviews every report; RAG provides citable evidence |
| False negatives (missed scams) | Medium | Critical | Recall-first design: structural analysis flags threats independently of RAG; Judge agent catches underconfidence |
| False positives eroding user trust | Low | Medium | Accepted trade-off — minor inconvenience vs. irreversible financial harm |
| Novel scams not in any database | High | Medium | Claude's structural analysis catches new scams; RAG absence noted in explanation, not used to suppress threat level |
| RAG knowledge base becoming stale | Medium | Medium | Dataset download script + re-ingest pipeline; seed documents cover evergreen patterns |
| PhishTank API rate limits | Medium | Low | URLhaus CSV download used as primary source; seeds cover key brand patterns |
| Chrome extension review delay | Low | Low | Demo via unpacked extension for capstone presentation |

---

## 11. Success Metrics — Demo Day

1. Live demo detects a known phishing URL (CRITICAL, confidence > 85%) with database citation in `verified_sources`
2. Novel phishing URL not in any database → still classified CRITICAL based on structural analysis alone
3. Paste-and-analyze correctly identifies a spam SMS and Nigerian 419 email with plain-English explanation
4. Chrome extension shows real-time warning banner on a test phishing page; popup updates without page refresh
5. Agent reasoning chain visible in UI (PreScreener → Analyzer → RAG → Explainer → Judge flow)
6. RAGAS automated evaluation runs end-to-end with GPT-4o-mini as independent judge (overall score 0.612)
7. Human-in-the-loop feedback recorded and visible at `/api/feedback/stats`

---

## 12. Future Roadmap (Post-Capstone)

| Phase   | Feature                                          | Timeline |
| ------- | ------------------------------------------------ | -------- |
| Phase 2 | Firefox extension support                        | Month 2  |
| Phase 2 | Mobile app (React Native) with SMS scanner       | Month 3  |
| Phase 3 | Real-time scam trend dashboard (community data)  | Month 4  |
| Phase 3 | Enterprise white-label API with SLA              | Month 5  |
| Phase 4 | Voice scam detection (phone call audio analysis) | Month 8  |
| Phase 4 | Multilingual support (Spanish, Hindi, Mandarin)  | Month 9  |

---

## Appendix: Competitive Landscape

| Tool                     | Approach                     | Limitation                   | Shield's Advantage               |
| ------------------------ | ---------------------------- | ---------------------------- | -------------------------------- |
| Google Safe Browsing     | Blocklist-based URL flagging | Only catches known threats   | AI reasons about NEW threats     |
| Norton Safe Web          | Reputation database          | No explanation to user       | Plain-English scam report        |
| Bitdefender TrafficLight | Browser extension            | No email/SMS scanning        | Unified URL + email + SMS        |
| VirusTotal               | Multi-scanner aggregation    | Technical, not user-friendly | Designed for non-technical users |
| ChatGPT (manual)         | User pastes content manually | No automation, no RAG        | Automated + RAG-grounded         |

---

_AI Scam Shield — Capstone Project 2026 | Version 1.0 | Confidential_
