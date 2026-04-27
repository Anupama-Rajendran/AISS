# AI Scam Shield (AISS)

A multi-agent, RAG-powered scam detection platform. Submit a URL, email body, or SMS message and receive a structured threat report with confidence score, red flags, plain-English explanation, and full AI reasoning chain.

---

## Architecture

```
User Input (URL / Email / SMS)
         │
         ▼
┌─────────────────────┐
│  PreScreener (SLM)  │  TF-IDF + structural features + stacked LR
│  <50ms, local       │  SAFE (p≥0.90) + root domain only → skip Claude
└────────┬────────────┘
         │ UNCERTAIN / LIKELY_SCAM  (or any URL with path/query/fragment)
         ▼
┌─────────────────────┐
│  Analyzer Agent     │  Rule-based extraction + Claude reasoning
│  (Claude)           │  → red flags, hypothesis, scam category
└────────┬────────────┘
         │
         ▼
┌─────────────────────┐     ┌──────────────────────────┐
│  RAG Retrieval      │────▶│  ChromaDB                │
│  (sentence-         │     │  URLhaus / UCI SMS /      │
│   transformers)     │     │  SpamAssassin (+ seeds)   │
└────────┬────────────┘     └──────────────────────────┘
         │
         ▼
┌─────────────────────┐
│  RAG Verifier Agent │  Cross-references retrieved evidence
│  (Claude)           │  Skeptic Pass: lowers confidence if no RAG match
└────────┬────────────┘
         │
         ▼
┌─────────────────────┐
│  Explainer Agent    │  Synthesises final user-facing report
│  (Claude)           │  Grounds plain_english in RAG docs + reasoning
└────────┬────────────┘
         │
         ▼
┌─────────────────────┐
│  Judge Agent        │  LLM-as-a-Judge review
│  (Claude)           │  Catches overconfidence, vague wording, inconsistency
└────────┬────────────┘
         │
         ▼
    ScanReport JSON
```

---

## Features

- **5-stage AI pipeline** — PreScreener → Analyzer → RAG Verifier → Explainer → Judge
- **LLM-as-a-Judge** — 5th stage Claude agent reviews and corrects every report before it is returned
- **Recall-first design** — missing a scam is worse than a false alarm; the system errs on the side of warning
- **Skeptic Pass (label only)** — flags absence of RAG evidence in the explanation without suppressing the threat level
- **Pre-screening classifier** — local ML model (<50ms) skips Claude at 95% confidence threshold
- **Smart path routing** — any URL with a path/query/fragment bypasses PreScreener and goes to Claude (prevents social media impersonation bypasses)
- **RAG grounding** — URLhaus, UCI SMS Spam, SpamAssassin + curated seed documents in ChromaDB
- **JWT authentication** — register, login, per-user scan history
- **Rate limiting** — 20 scans/day free tier
- **Chrome extension** — auto-scans every page, badge + warning banner, real-time popup updates via `chrome.storage.onChanged`
- **Human-in-the-loop** — thumbs up/down feedback stored for PreScreener retraining
- **RAGAS evaluation** — automated RAG quality metrics using GPT-4o-mini as independent judge
- **REST API** — full OpenAPI docs at `/docs`

---

## Quick Start (Docker)

```bash
# 1. Clone and enter the project
git clone <repo-url>
cd AISS

# 2. Create your .env file
copy .env.example .env
# Edit .env — set ANTHROPIC_API_KEY and SECRET_KEY

# 3. Start all services
docker compose up --build

# 4. Download public datasets (one-time, run on host)
cd data/
python download_datasets.py      # downloads UCI SMS, SpamAssassin, URLhaus CSV

# 5. Seed + ingest the RAG knowledge base (inside Docker)
docker compose exec backend python -m rag.ingest_all --seed-samples   # quick (40 docs)
docker compose exec backend python -m rag.ingest_all --limit 500       # full datasets

# 6. Train the pre-screener (one-time)
docker compose exec backend python -m prescreener.train --eval

# 7. Open the app
#    Web UI   → http://localhost:3000
#    API docs → http://localhost:8000/docs
#    Health   → http://localhost:8000/health/full
```

---

## Environment Variables

| Variable | Required | Description |
|---|---|---|
| `ANTHROPIC_API_KEY` | ✅ | Anthropic API key (Claude agents + optional Judge fallback) |
| `SECRET_KEY` | ✅ | JWT signing secret (min 32 chars) |
| `DATABASE_URL` | ✅ | PostgreSQL async URL (set automatically in Docker) |
| `OPENAI_API_KEY` | For RAGAS evals | GPT-4o-mini judge for `evals/ragas_eval.py` |
| `CLAUDE_MODEL` | | Default: `claude-sonnet-4-5` |
| `CHROMA_PERSIST_DIR` | | ChromaDB storage path (default: `/chroma_data` in Docker) |
| `FREE_TIER_REQUESTS_PER_DAY` | | Default: 20 |
| `DEBUG` | | `true` for verbose SQL logs |

---

## Local Development (without Docker)

### Backend
```bash
cd backend
pip install -r requirements.txt
# Add DATABASE_URL=sqlite+aiosqlite:///./aiss.db to .env for quick start
pip install aiosqlite
uvicorn main:app --reload --port 8000
```

### Frontend
```bash
cd frontend
npm install
npm run dev   # http://localhost:5173
```

---

## Running Tests

```bash
cd backend
pytest tests/ -v
```

| Test file | Coverage |
|---|---|
| `test_url_extractor.py` | Typosquatting, SSL, shorteners, obfuscation |
| `test_email_extractor.py` | Urgency phrases, sender mismatch, credential requests |
| `test_sms_extractor.py` | Delivery scams, OTP theft, prize fraud |
| `test_prescreener.py` | SLM classifier, SAFE/UNCERTAIN/LIKELY_SCAM decisions |
| `test_pipeline.py` | Full pipeline flow, Skeptic Pass, fallback reports |
| `test_security.py` | JWT tokens, bcrypt hashing |
| `test_auth_api.py` | Register/login/history API (in-memory SQLite) |

---

## Retraining the PreScreener

```bash
# Inside Docker
docker compose exec backend python -m prescreener.train --eval

# Locally
cd backend
python -m prescreener.train --eval
```

Sample output:
```
              precision    recall  f1-score
safe              0.95      1.00      0.98
scam              1.00      0.80      0.89
ROC-AUC: 1.0000
```

---

## Demo & Evaluation

```bash
# Live demo — curated test cases with colour-coded terminal output
python scripts/demo.py

# Full benchmark evaluation (labelled samples through live API)
python scripts/eval_pipeline.py

# Quick benchmark (first 20 samples)
python scripts/eval_pipeline.py --quick

# Save results to JSON
python scripts/eval_pipeline.py --output results.json
```

---

## RAGAS RAG Evaluation

Automated evaluation of RAG quality using the RAGAS framework (faithfulness, answer relevancy, context precision, context recall). Uses GPT-4o-mini as an independent judge to avoid self-grading bias.

```bash
cd evals/
pip install -r requirements.txt

# Quick run (5 cases, ~5 min)
python ragas_eval.py --quick

# Full run (20 cases, ~25 min)
python ragas_eval.py

# Filter by input type
python ragas_eval.py --type url
python ragas_eval.py --type sms
python ragas_eval.py --type email

# Save results to custom directory
python ragas_eval.py --output results/
```

**Latest scores (20 cases, 516-doc ChromaDB KB):**

| Metric | Score | Description |
|---|---|---|
| answer_relevancy | 0.758 | Plain-English answers relevant to scanned content |
| context_precision | 0.620 | RAG retrieves mostly relevant documents |
| context_recall | 0.600 | RAG covers key evidence from ground truth |
| faithfulness | 0.469 | Answers grounded in RAG docs (limited by KB size) |
| **Overall** | **0.612** | Moderate — grows with larger knowledge base |

> **Note:** `OPENAI_API_KEY` must be set in `.env` to run RAGAS (uses GPT-4o-mini as judge). Use `--judge sonnet` as a fallback if no OpenAI key is available (self-grading bias applies).

---

## RAG Knowledge Base

### Data sources

| Dataset | Collection | Docs | Source |
|---|---|---|---|
| URLhaus (abuse.ch) | `phishing_urls` | 500 | CSV download — `data/download_datasets.py` |
| Seed samples | `phishing_urls` | 16 | Curated — `backend/rag/ingest_all.py` |
| UCI SMS Spam | `spam_sms` | ~747 | CSV download — `data/download_datasets.py` |
| SpamAssassin | `spam_email` | ~976 | Tar download — `data/download_datasets.py` |

### Downloading datasets

```bash
cd data/
python download_datasets.py          # all three datasets (~15 MB total)
python download_datasets.py --skip-sa  # skip SpamAssassin
```

### Re-ingesting after download

```bash
docker compose exec backend python -m rag.ingest_all            # all sources, local files
docker compose exec backend python -m rag.ingest_all --limit 500  # limit per source
docker compose exec backend python -m rag.ingest_all --seed-samples  # 40-doc seed only
```

### How RAG is used in the pipeline

RAG acts as a **corroboration layer**. Claude detects; RAG confirms and cites.

| Role | Effect |
|---|---|
| Confirmation | Upgrades `LIKELY_SCAM → CONFIRMED_SCAM` when database records match |
| Source citation | Adds auditable database evidence to `verified_sources` |
| Recency | Catches post-training-cutoff threats confirmed in live databases |
| Skeptic Pass (label) | Notes absence of database record in the explanation — does NOT lower threat level |

**What changed from V1 (original design):**

| | V1 — RAG as Gatekeeper | V2 — RAG as Corroboration (current) |
|---|---|---|
| No RAG match | Skeptic Pass → capped LOW/MEDIUM | Threat level unchanged — structural flags stand |
| Novel phishing URL | MEDIUM 45/100 | CRITICAL 92/100 |
| Design priority | Precision (avoid false alarms) | Recall (catch every scam) |
| PreScreener threshold | 90% | 95% |

> The V1 design was discovered to be wrong through RAGAS evaluation: faithfulness 0.47 showed Claude was reasoning from its own knowledge, not from RAG docs — RAG wasn't the detector. Redesigning RAG as a corroboration layer aligned the system with its core mission.

---

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Liveness check |
| `GET` | `/health/full` | DB + RAG + PreScreener + Claude status |
| `POST` | `/api/scan/` | Submit content for analysis |
| `GET` | `/api/scan/{scan_id}` | Retrieve a scan report by ID |
| `POST` | `/api/auth/register` | Create account |
| `POST` | `/api/auth/login` | Get JWT token |
| `GET` | `/api/auth/me` | Current user info + scan counter |
| `GET` | `/api/history/` | Paginated scan history |
| `DELETE` | `/api/history/{scan_id}` | Delete scan from history |
| `POST` | `/api/feedback/` | Submit verdict feedback (thumbs up/down) |
| `GET` | `/api/feedback/stats` | Aggregate accuracy + correction stats |
| `GET` | `/api/feedback/queue` | Borderline scans pending human review |
| `GET` | `/api/rag/stats` | ChromaDB collection document counts |
| `POST` | `/api/rag/query` | Retrieve raw RAG context documents (used by RAGAS) |
| `GET` | `/api/rag/prescreener` | PreScreener model status |

Full interactive docs: **http://localhost:8000/docs**

---

## Chrome Extension

1. Open `chrome://extensions` → enable **Developer mode**
2. Click **Load unpacked** → select the `extension/` folder
3. Pin the AISS icon to your toolbar
4. Navigate to any page — the extension auto-scans and shows a badge
5. Popup updates in real-time without requiring a page refresh

| Badge | Threat level |
|---|---|
| `S` (green) | SAFE |
| `L` (yellow-green) | LOW |
| `M` (amber) | MEDIUM |
| `H` (orange) | HIGH |
| `!!` (red) | CRITICAL — warning banner shown on page |

---

## Human-in-the-Loop Feedback

Every scan report shows a **"Was this verdict correct?"** widget. Corrections are stored in `scan_feedback` and used to:

- Monitor real-world accuracy: `GET /api/feedback/stats`
- Review borderline cases: `GET /api/feedback/queue`
- Build a labelled dataset for PreScreener retraining

---

## Product Spec Alignment

The application implements all critical features from `PRODUCT-SPEC.md`. Notable additions beyond the original spec:

| Addition | Description |
|---|---|
| **LLM-as-a-Judge** | 5th pipeline stage — Claude reviews every report for calibration, consistency, and clarity |
| **RAGAS evaluation** | Automated RAG quality framework with independent GPT-4o-mini judge |
| **Smart path routing** | URLs with path/query/fragment always bypass PreScreener (catches social media impersonation) |
| **Dataset download script** | `data/download_datasets.py` fetches UCI SMS, SpamAssassin, URLhaus automatically |

Features from spec deferred post-capstone: Form Guard overlay, B2B portal, Threat Feed, Webhooks, Firefox extension.

---

## Tech Stack

| Layer | Technology |
|---|---|
| AI agents | Anthropic Claude (claude-sonnet-4-5) |
| RAG embeddings | `all-MiniLM-L6-v2` via sentence-transformers |
| Vector DB | ChromaDB (persistent, Docker volume) |
| PreScreener | TF-IDF + stacked LogisticRegression (scikit-learn) |
| Backend | FastAPI + SQLAlchemy async (asyncpg) |
| Database | PostgreSQL |
| Auth | JWT (python-jose) + bcrypt (passlib 1.7.4 + bcrypt 4.0.1) |
| Frontend | React + TailwindCSS + Vite |
| Chrome Extension | Manifest V3 service worker |
| Infrastructure | Docker Compose |
| RAGAS eval judge | GPT-4o-mini (OpenAI) — independent model family |
