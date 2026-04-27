"""
AISS RAGAS Evaluation
----------------------
Evaluates the RAG pipeline of AI Scam Shield using the RAGAS framework.

Metrics evaluated:
  - faithfulness        : Is the explanation grounded in retrieved RAG context?
  - answer_relevancy    : Is the plain-English answer relevant to the scanned content?
  - context_precision   : Did RAG retrieve the right examples (not noise)?
  - context_recall      : Did RAG retrieve all relevant scam evidence?

Judge LLM:
  RAGAS uses a separate LLM to evaluate each metric — this is the "judge."

  Default: GPT-4o mini (gpt-4o-mini) — OpenAI's fast, cheap model.
  This is intentionally a DIFFERENT model family from the system under test (Claude).
  Using the same family as both system and judge causes self-grading bias —
  Claude would rate its own outputs as faithful even when they're not.

  Judge options:
    gpt-4o-mini  — default. Fast, cheap, independent. Good for daily CI evals.
    gpt-4o       — slower, more expensive, stronger reasoning. Use for final evals.
    sonnet       — Claude 3.5 Sonnet fallback (use only if no OpenAI key available).

Usage:
    cd evals/
    pip install -r requirements.txt
    python ragas_eval.py                           # full dataset, GPT-4o mini judge
    python ragas_eval.py --quick                   # first 5 cases only
    python ragas_eval.py --judge gpt-4o            # stronger OpenAI judge
    python ragas_eval.py --judge sonnet            # Claude Sonnet fallback
    python ragas_eval.py --output results/         # save JSON + CSV report
    python ragas_eval.py --type url                # filter by input type

Requirements:
    - Backend must be running: docker compose up -d
    - OPENAI_API_KEY must be set in ../.env  (required for default judge)
    - ANTHROPIC_API_KEY must be set in ../.env  (required for --judge sonnet)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

import httpx
from dotenv import load_dotenv

# Load env from project root
load_dotenv(Path(__file__).parent.parent / ".env")

ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
API_BASE = "http://localhost:8000"

# ── Imports with helpful error messages ─────────────────────────────────────
try:
    from datasets import Dataset
except ImportError:
    print("ERROR: Run 'pip install -r requirements.txt' first")
    sys.exit(1)

try:
    from ragas import evaluate
    from ragas.metrics import (
        faithfulness,
        answer_relevancy,
        context_precision,
        context_recall,
    )
    from ragas.llms import LangchainLLMWrapper
    from langchain_anthropic import ChatAnthropic
except ImportError:
    print("ERROR: Run 'pip install -r requirements.txt' first")
    sys.exit(1)

from dataset import EVAL_DATASET


# ── Helpers ──────────────────────────────────────────────────────────────────

def check_backend() -> bool:
    try:
        r = httpx.get(f"{API_BASE}/health", timeout=5)
        return r.status_code == 200
    except Exception:
        return False


def scan(content: str, input_type: str, timeout: float = 180.0) -> dict | None:
    """Hit the live /api/scan/ endpoint and return the report."""
    try:
        r = httpx.post(
            f"{API_BASE}/api/scan/",
            json={"content": content, "input_type": input_type},
            timeout=timeout,
        )
        r.raise_for_status()
        return r.json()
    except Exception as e:
        print(f"  [SCAN ERROR] {e}")
        return None


def get_rag_contexts(content: str, input_type: str) -> list[str]:
    """
    Hit the /api/rag/query endpoint to get the raw RAG contexts
    that were retrieved for this content.
    """
    try:
        r = httpx.post(
            f"{API_BASE}/api/rag/query",
            json={"query": content, "input_type": input_type, "top_k": 5},
            timeout=30,
        )
        if r.status_code == 200:
            data = r.json()
            return [doc.get("document", "") for doc in data.get("results", [])]
    except Exception:
        pass
    return ["No RAG context available"]


# ── Main evaluation ──────────────────────────────────────────────────────────

def build_ragas_dataset(cases: list[dict], verbose: bool = True) -> Dataset:
    """
    Run each test case through the live API and collect:
      question   = the scanned content
      answer     = the generated plain_english explanation
      contexts   = the RAG documents retrieved
      ground_truth = human-expert explanation
    """
    questions, answers, contexts_list, ground_truths = [], [], [], []

    for i, case in enumerate(cases, 1):
        if verbose:
            print(f"  [{i}/{len(cases)}] {case['input_type'].upper()} | {case['input'][:60]!r}")

        t0 = time.monotonic()
        report = scan(case["input"], case["input_type"])
        elapsed = time.monotonic() - t0

        if report is None:
            print(f"    SKIPPED - scan request failed (network/server error)")
            continue

        # Detect pipeline fallback — means the scan didn't actually run
        # (e.g. Anthropic credits exhausted, agent error). Skip these entirely
        # to avoid polluting RAGAS with garbage "analysis failed" answers.
        plain_english = report.get("plain_english", "")
        scam_category = report.get("scam_category", "")
        is_fallback = (
            "analysis ran into a problem" in plain_english.lower()
            or scam_category == "Analysis Error"
            or report.get("confidence_score", -1) == 0
        )
        if is_fallback:
            print(f"    SKIPPED - pipeline returned fallback (API error or credits exhausted)")
            continue

        got_level = report.get("threat_level", "?")
        expected  = case["ground_truth"]
        match     = "[OK]" if got_level == expected else f"[FAIL] (expected {expected})"

        if verbose:
            print(f"    -> {got_level} {report.get('confidence_score',0)}/100  {match}  ({elapsed:.1f}s)")

        # Get raw RAG contexts — filter out empty strings
        rag_contexts = [c for c in get_rag_contexts(case["input"], case["input_type"]) if c.strip()]
        if not rag_contexts:
            rag_contexts = ["No matching scam patterns found in knowledge base."]

        questions.append(case["input"])
        # Answer = plain English only (no prefix) — cleaner for RAGAS to evaluate
        answers.append(plain_english)
        contexts_list.append(rag_contexts)
        ground_truths.append(case["ground_truth_reason"])

    return Dataset.from_dict({
        "question":     questions,
        "answer":       answers,
        "contexts":     contexts_list,
        "ground_truth": ground_truths,
    })


def build_judge_llm(judge: str) -> object:
    """
    Build the RAGAS judge LLM.

    Default: gpt-4o-mini — OpenAI's fast model.
    Chosen because it is a DIFFERENT model family from Claude (the system under test).
    This avoids self-grading bias where a model inflates scores for its own outputs.

    Options:
      gpt-4o-mini — DEFAULT. Fast, cheap, independent. ~$0.15/MTok input.
      gpt-4o      — Stronger reasoning, higher cost. Use for final pre-release evals.
      sonnet      — Claude 3.5 Sonnet fallback (same family as system — use only
                    if no OpenAI API key is available).
    """
    OPENAI_MODELS = {
        "gpt-4o-mini": "gpt-4o-mini",
        "gpt-4o":      "gpt-4o",
    }

    if judge in OPENAI_MODELS:
        try:
            from langchain_openai import ChatOpenAI
        except ImportError:
            print("ERROR: Run 'python -m pip install langchain-openai' first")
            sys.exit(1)
        openai_key = os.getenv("OPENAI_API_KEY", "")
        if not openai_key:
            print("ERROR: OPENAI_API_KEY not set in ../.env")
            print("  Add:  OPENAI_API_KEY=sk-... to your .env file")
            sys.exit(1)
        model_id = OPENAI_MODELS[judge]
        independence_note = "(independent - different model family from system under test)"
        print(f"  Judge LLM : {model_id}  {independence_note}")
        return LangchainLLMWrapper(ChatOpenAI(model=model_id, api_key=openai_key))

    if judge == "sonnet":
        if not ANTHROPIC_API_KEY:
            print("ERROR: ANTHROPIC_API_KEY not set in ../.env (required for --judge sonnet)")
            sys.exit(1)
        model_id = "claude-3-5-sonnet-20241022"
        print(
            f"  Judge LLM : {model_id}\n"
            f"  [!] Warning: Using Claude to judge a Claude-powered system may inflate scores.\n"
            f"      For an unbiased eval use: python ragas_eval.py  (default GPT-4o mini)"
        )
        return LangchainLLMWrapper(
            ChatAnthropic(model=model_id, api_key=ANTHROPIC_API_KEY)
        )

    print(f"ERROR: Unknown judge '{judge}'. Choose: gpt-4o-mini, gpt-4o, sonnet")
    sys.exit(1)


def run_ragas(dataset: Dataset, judge: str = "gpt-4o-mini") -> dict:
    """Run RAGAS metrics and return results dict."""
    print("\nRunning RAGAS metrics...")
    llm = build_judge_llm(judge)

    result = evaluate(
        dataset=dataset,
        metrics=[
            faithfulness,
            answer_relevancy,
            context_precision,
            context_recall,
        ],
        llm=llm,
    )

    scores = {
        "faithfulness":      round(float(result["faithfulness"]),      3),
        "answer_relevancy":  round(float(result["answer_relevancy"]),  3),
        "context_precision": round(float(result["context_precision"]), 3),
        "context_recall":    round(float(result["context_recall"]),    3),
    }
    scores["overall"] = round(sum(scores.values()) / len(scores), 3)

    return scores


def print_scores(scores: dict):
    """Pretty-print RAGAS scores with interpretation."""
    THRESHOLDS = {
        "faithfulness":      (0.85, "Is the explanation grounded in RAG evidence?"),
        "answer_relevancy":  (0.80, "Is the plain-English answer relevant to the content?"),
        "context_precision": (0.75, "Did RAG retrieve the right examples (not noise)?"),
        "context_recall":    (0.70, "Did RAG retrieve all relevant scam evidence?"),
    }

    print("\n" + "=" * 60)
    print("  RAGAS EVALUATION RESULTS - AI Scam Shield")
    print("=" * 60)

    for metric, (threshold, description) in THRESHOLDS.items():
        score = scores.get(metric, 0)
        bar   = "#" * int(score * 20) + "." * (20 - int(score * 20))
        status = "PASS" if score >= threshold else "FAIL"
        print(f"\n  {metric.upper()}")
        print(f"  [{bar}] {score:.3f}  {status}")
        print(f"  {description}")
        if score < threshold:
            print(f"  [!] Below threshold ({threshold}) -- review RAG knowledge base")

    print(f"\n  OVERALL SCORE: {scores['overall']:.3f}")
    print("=" * 60)

    # Interpretation guide
    print("\n  Score interpretation:")
    print("   > 0.85  Excellent - production ready")
    print("   > 0.70  Good - minor improvements needed")
    print("   > 0.55  Moderate - RAG knowledge base needs expansion")
    print("   < 0.55  Poor - significant issues with retrieval or generation")


def save_results(scores: dict, dataset: Dataset, output_dir: Path, data_type: str = "mixed"):
    """Save scores and per-sample results to output directory."""
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    data_type_notes = {
        "mixed":     "All cases including SAFE — SAFE cases score 0 on retrieval metrics, pulling overall down",
        "scam_only": "Scam/threat cases only — SAFE cases excluded for fair RAG retrieval measurement",
    }

    # Save summary scores
    summary_path = output_dir / f"ragas_scores_{timestamp}.json"
    with open(summary_path, "w") as f:
        json.dump({
            "timestamp":       timestamp,
            "data_type":       data_type,
            "data_type_note":  data_type_notes.get(data_type, ""),
            "scores":          scores,
        }, f, indent=2)
    print(f"\n  Scores saved: {summary_path}")

    # Save per-sample dataset as CSV
    try:
        import pandas as pd
        df = dataset.to_pandas()
        df["answer_short"] = df["answer"].str[:80]
        csv_path = output_dir / f"ragas_samples_{timestamp}.csv"
        df[["question", "answer_short", "ground_truth"]].to_csv(csv_path, index=False)
        print(f"  Samples saved: {csv_path}")
    except ImportError:
        pass


# ── Entry point ──────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="AISS RAGAS Evaluation")
    parser.add_argument("--quick",      action="store_true", help="Run first 5 cases only")
    parser.add_argument("--type",       choices=["url", "sms", "email"], help="Filter by input type")
    parser.add_argument("--scam-only",  action="store_true", help="Exclude SAFE cases — fair RAG retrieval measurement")
    parser.add_argument("--output",     default=None, help="Directory to save results (default: ragas_eval_results/ at project root)")
    parser.add_argument("--no-save", action="store_true", help="Don't save results to disk")
    parser.add_argument(
        "--judge",
        choices=["gpt-4o-mini", "gpt-4o", "sonnet"],
        default="gpt-4o-mini",
        help=(
            "LLM used by RAGAS to evaluate metrics. "
            "'gpt-4o-mini' = GPT-4o mini, default, fast + independent (needs OPENAI_API_KEY). "
            "'gpt-4o' = GPT-4o, stronger reasoning, higher cost. "
            "'sonnet' = Claude 3.5 Sonnet fallback (same family — self-grading risk). "
            "Default: gpt-4o-mini"
        ),
    )
    args = parser.parse_args()

    print("\nAI Scam Shield - RAGAS Evaluation")
    print("=" * 60)

    # 1. Health check
    if not check_backend():
        print("ERROR: Backend not reachable at http://localhost:8000")
        print("  Start it with: docker compose up -d")
        sys.exit(1)
    print("Backend healthy [OK]")

    # 2. Filter dataset
    cases = EVAL_DATASET
    if args.type:
        cases = [c for c in cases if c["input_type"] == args.type]
    if getattr(args, "scam_only", False):
        before = len(cases)
        cases = [c for c in cases if c["ground_truth"] != "SAFE"]
        print(f"Scam-only mode: {before} -> {len(cases)} cases (excluded {before - len(cases)} SAFE cases)")
    if args.quick:
        cases = cases[:5]

    data_type = "scam_only" if getattr(args, "scam_only", False) else "mixed"
    print(f"Running {len(cases)} test cases  [{data_type}]...\n")

    # 3. Collect scan results + RAG contexts
    dataset = build_ragas_dataset(cases)

    collected = len(dataset)
    total     = len(cases)
    skipped   = total - collected

    if collected == 0:
        print("\nERROR: 0 usable samples collected. All scans failed or returned fallback.")
        print("\nCommon causes:")
        print("  1. Anthropic credits exhausted - top up at console.anthropic.com")
        print("  2. ANTHROPIC_API_KEY not set correctly in .env")
        print("  3. Backend not running - check: docker compose ps")
        print("\nVerify with: curl http://localhost:8000/health/full")
        sys.exit(1)

    if skipped > 0:
        print(f"\n  {collected}/{total} samples collected ({skipped} skipped - see above)")
        if collected < total * 0.5:
            print("  WARNING: More than half of cases were skipped. Results may not be representative.")
    else:
        print(f"\nCollected {collected}/{total} samples for RAGAS evaluation.")

    # 4. Run RAGAS metrics
    scores = run_ragas(dataset, judge=args.judge)

    # 5. Print results
    print_scores(scores)

    # 6. Save results
    if not args.no_save:
        output_dir = Path(args.output) if args.output else Path(__file__).parent / "ragas_eval_results"
        save_results(scores, dataset, output_dir, data_type=data_type)


if __name__ == "__main__":
    main()
