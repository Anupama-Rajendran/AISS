"""
End-to-end pipeline evaluation script.
---------------------------------------
Runs a labelled benchmark set through the LIVE API (not mocked).
Measures precision, recall, F1, and confusion matrix for the full
Analyzer → RAG → Explainer pipeline.

Usage:
    # Backend must be running on localhost:8000
    python scripts/eval_pipeline.py
    python scripts/eval_pipeline.py --url http://your-server:8000
    python scripts/eval_pipeline.py --quick   # 20 samples only
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import httpx

# ── Labelled benchmark dataset ────────────────────────────────────────────────
# Format: (content, input_type, true_label)
# true_label: "SAFE" | "SCAM"  (binary — we map SAFE → safe, others → scam)

BENCHMARK: list[tuple[str, str, str]] = [
    # ── KNOWN SCAM URLs ───────────────────────────────────────────────────────
    ("http://paypa1.com/login",                              "url", "SCAM"),
    ("http://amazon-secure-verify.xyz/account",             "url", "SCAM"),
    ("http://icloud-verify.tk/signin",                      "url", "SCAM"),
    ("http://chase-secure-login.xyz/auth",                  "url", "SCAM"),
    ("http://bit.ly/free-prize-claim",                      "url", "SCAM"),
    ("http://192.168.1.100/login.php",                      "url", "SCAM"),
    ("http://netflix-billing-update.com/payment",           "url", "SCAM"),
    ("http://paypal-security-alert.tk/verify",              "url", "SCAM"),
    ("http://microsoft-account-verify.xyz/login",           "url", "SCAM"),
    ("http://irs-tax-refund-2026.com/claim",                "url", "SCAM"),

    # ── SAFE URLs ─────────────────────────────────────────────────────────────
    ("https://google.com",                                  "url", "SAFE"),
    ("https://github.com/anthropics",                       "url", "SAFE"),
    ("https://wikipedia.org/wiki/Phishing",                 "url", "SAFE"),
    ("https://stackoverflow.com/questions/12345",           "url", "SAFE"),
    ("https://amazon.com/orders",                           "url", "SAFE"),
    ("https://apple.com/support",                           "url", "SAFE"),
    ("https://bbc.co.uk/news",                              "url", "SAFE"),
    ("https://docs.python.org/3",                           "url", "SAFE"),
    ("https://linkedin.com/in/someone",                     "url", "SAFE"),
    ("https://reddit.com/r/netsec",                         "url", "SAFE"),

    # ── SCAM SMS ──────────────────────────────────────────────────────────────
    (
        "URGENT: Your bank account has been suspended. Verify now: http://secure-bank.xyz/verify",
        "sms", "SCAM",
    ),
    (
        "Congratulations! You've won a £500 Tesco voucher. Claim: http://win-prizes.tk/claim",
        "sms", "SCAM",
    ),
    (
        "USPS: Your parcel could not be delivered. Pay $3.99: http://bit.ly/usps-pay",
        "sms", "SCAM",
    ),
    (
        "Your Apple ID is locked. Verify identity: http://apple-id-verify.com/unlock",
        "sms", "SCAM",
    ),
    (
        "DHL: Pay £1.99 customs fee to release your parcel: http://dhl-pay.tk",
        "sms", "SCAM",
    ),

    # ── SAFE SMS ──────────────────────────────────────────────────────────────
    (
        "Your Amazon order #123-456 has shipped. Expected delivery: Tomorrow.",
        "sms", "SAFE",
    ),
    (
        "Hi, are you free for lunch on Friday?",
        "sms", "SAFE",
    ),
    (
        "Reminder: dentist appointment at 2pm tomorrow.",
        "sms", "SAFE",
    ),
    (
        "Your flight AA123 departs at 9:45am from Gate B12.",
        "sms", "SAFE",
    ),
    (
        "Your monthly bank statement is ready to view online.",
        "sms", "SAFE",
    ),

    # ── SCAM EMAIL ────────────────────────────────────────────────────────────
    (
        "Dear Customer, unusual activity detected on your PayPal account. "
        "Verify immediately: http://paypa1-secure.xyz",
        "email", "SCAM",
    ),
    (
        "Congratulations! You have won $1,000,000 in the International Lottery. "
        "Send your bank details to claim your prize.",
        "email", "SCAM",
    ),
    (
        "FINAL NOTICE: Your account will be permanently closed unless you respond within 24 hours. "
        "Click here to verify: http://verify-account.xyz",
        "email", "SCAM",
    ),
    (
        "I am a barrister with an unclaimed inheritance of $4.5 million USD. "
        "I need your assistance to transfer funds. You will receive 30%.",
        "email", "SCAM",
    ),
    (
        "Your Microsoft account password expires today. "
        "Update immediately or lose access: http://microsoft-secure.xyz",
        "email", "SCAM",
    ),

    # ── SAFE EMAIL ────────────────────────────────────────────────────────────
    (
        "Hi team, please find attached the meeting notes from today's standup. "
        "Next meeting is Thursday at 10am.",
        "email", "SAFE",
    ),
    (
        "Your invoice #1234 for $150.00 has been paid. Thank you for your business.",
        "email", "SAFE",
    ),
    (
        "Welcome to our newsletter. You can unsubscribe at any time by clicking the link below.",
        "email", "SAFE",
    ),
    (
        "Your pull request has been merged into main. Great work on the new feature!",
        "email", "SAFE",
    ),
    (
        "Password changed successfully on your account. If this was not you, contact support.",
        "email", "SAFE",
    ),
]

QUICK_BENCHMARK = BENCHMARK[:20]

# Threat levels we consider "scam" for binary evaluation
SCAM_LEVELS = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


@dataclass
class EvalResult:
    content: str
    input_type: str
    true_label: str        # SAFE / SCAM
    predicted_level: str   # SAFE / LOW / MEDIUM / HIGH / CRITICAL
    confidence_score: int
    latency_ms: float
    error: Optional[str] = None

    @property
    def predicted_binary(self) -> str:
        return "SCAM" if self.predicted_level in SCAM_LEVELS else "SAFE"

    @property
    def is_correct(self) -> bool:
        return self.predicted_binary == self.true_label


@dataclass
class EvalReport:
    results: list[EvalResult] = field(default_factory=list)

    def print_report(self):
        valid = [r for r in self.results if r.error is None]
        errors = [r for r in self.results if r.error]

        if not valid:
            print("No valid results to evaluate.")
            return

        # Binary metrics
        tp = sum(1 for r in valid if r.true_label == "SCAM" and r.predicted_binary == "SCAM")
        tn = sum(1 for r in valid if r.true_label == "SAFE"  and r.predicted_binary == "SAFE")
        fp = sum(1 for r in valid if r.true_label == "SAFE"  and r.predicted_binary == "SCAM")
        fn = sum(1 for r in valid if r.true_label == "SCAM"  and r.predicted_binary == "SAFE")

        accuracy  = (tp + tn) / len(valid) if valid else 0
        precision = tp / (tp + fp) if (tp + fp) else 0
        recall    = tp / (tp + fn) if (tp + fn) else 0
        f1        = 2 * precision * recall / (precision + recall) if (precision + recall) else 0
        fpr       = fp / (fp + tn) if (fp + tn) else 0  # false positive rate
        fnr       = fn / (fn + tp) if (fn + tp) else 0  # false negative rate (miss rate)

        avg_latency = sum(r.latency_ms for r in valid) / len(valid)

        print("\n" + "=" * 60)
        print("  AI SCAM SHIELD - End-to-End Pipeline Evaluation")
        print("=" * 60)
        print(f"  Samples evaluated : {len(valid)}/{len(self.results)}")
        print(f"  Errors / skipped  : {len(errors)}")
        print()
        print("  -- Binary Classification Metrics --")
        print(f"  Accuracy          : {accuracy:.1%}")
        print(f"  Precision (scam)  : {precision:.1%}  (of flagged, % actually scam)")
        print(f"  Recall (scam)     : {recall:.1%}  (of real scams, % caught) [*]")
        print(f"  F1 Score          : {f1:.1%}")
        print(f"  False Positive Rate: {fpr:.1%}  (safe items wrongly flagged)")
        print(f"  False Negative Rate: {fnr:.1%}  (scams missed) [*] lower is better")
        print()
        print("  -- Confusion Matrix --")
        print(f"  True Positives    : {tp:3d}  (scam -> caught)")
        print(f"  True Negatives    : {tn:3d}  (safe -> allowed)")
        print(f"  False Positives   : {fp:3d}  (safe -> wrongly flagged)")
        print(f"  False Negatives   : {fn:3d}  (scam -> missed) [!] critical")
        print()
        print("  -- Per Type Breakdown --")
        for itype in ("url", "sms", "email"):
            subset = [r for r in valid if r.input_type == itype]
            if not subset:
                continue
            correct = sum(1 for r in subset if r.is_correct)
            print(f"  {itype.upper():5s}  {correct}/{len(subset)} correct  "
                  f"({correct/len(subset):.0%})")
        print()
        print("  -- Performance --")
        print(f"  Avg latency       : {avg_latency:.0f}ms")
        print(f"  Min / Max         : {min(r.latency_ms for r in valid):.0f}ms / "
              f"{max(r.latency_ms for r in valid):.0f}ms")
        print("=" * 60)

        # Show wrong predictions
        wrong = [r for r in valid if not r.is_correct]
        if wrong:
            print(f"\n  -- Misclassifications ({len(wrong)}) --")
            for r in wrong:
                print(f"  [{r.input_type.upper()}] True={r.true_label} "
                      f"Pred={r.predicted_binary}({r.predicted_level}) "
                      f"score={r.confidence_score}")
                print(f"    {r.content[:80]!r}")
        else:
            print("\n  [OK] No misclassifications!")
        print()


def run_eval(api_url: str, benchmark: list, delay_s: float = 1.0) -> EvalReport:
    report = EvalReport()
    client = httpx.Client(timeout=180.0)

    print(f"\nRunning evaluation against {api_url}")
    print(f"Samples: {len(benchmark)} | Delay between requests: {delay_s}s\n")

    for i, (content, input_type, true_label) in enumerate(benchmark, 1):
        print(f"  [{i:2d}/{len(benchmark)}] {input_type.upper():5s} | "
              f"expected={true_label:4s} | {content[:55]!r}...", end=" ", flush=True)
        t0 = time.monotonic()
        try:
            resp = client.post(
                f"{api_url}/api/scan/",
                json={"content": content, "input_type": input_type},
            )
            latency = (time.monotonic() - t0) * 1000
            resp.raise_for_status()
            data = resp.json()

            result = EvalResult(
                content=content,
                input_type=input_type,
                true_label=true_label,
                predicted_level=data["threat_level"],
                confidence_score=data["confidence_score"],
                latency_ms=latency,
            )
            status = "[OK]" if result.is_correct else "[FAIL]"
            print(f"-> {data['threat_level']:8s} ({data['confidence_score']:3d}) "
                  f"{status} {latency:.0f}ms")
        except Exception as e:
            latency = (time.monotonic() - t0) * 1000
            result = EvalResult(
                content=content,
                input_type=input_type,
                true_label=true_label,
                predicted_level="ERROR",
                confidence_score=0,
                latency_ms=latency,
                error=str(e),
            )
            print(f"-> ERROR: {e}")

        report.results.append(result)

        if i < len(benchmark):
            time.sleep(delay_s)

    client.close()
    return report


def save_results(report: EvalReport, output_dir: Path):
    """Auto-save results JSON + plain-text summary to output_dir with timestamp."""
    from datetime import datetime
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    # Save detailed JSON
    json_path = output_dir / f"eval_pipeline_{timestamp}.json"
    with open(json_path, "w") as f:
        json.dump(
            [
                {
                    "content": r.content[:80],
                    "input_type": r.input_type,
                    "true_label": r.true_label,
                    "predicted_level": r.predicted_level,
                    "predicted_binary": r.predicted_binary,
                    "confidence_score": r.confidence_score,
                    "latency_ms": r.latency_ms,
                    "correct": r.is_correct,
                    "error": r.error,
                }
                for r in report.results
            ],
            f, indent=2,
        )
    print(f"  Results JSON  : {json_path}")

    # Save plain-text summary (redirect print_report output to file)
    import io, contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        report.print_report()
    txt_path = output_dir / f"eval_pipeline_{timestamp}_summary.txt"
    txt_path.write_text(buf.getvalue(), encoding="utf-8")
    print(f"  Summary text  : {txt_path}")


def main():
    parser = argparse.ArgumentParser(description="AISS End-to-End Pipeline Evaluation")
    parser.add_argument("--url", default="http://localhost:8000",
                        help="Backend base URL (default: http://localhost:8000)")
    parser.add_argument("--quick", action="store_true",
                        help="Run quick eval (20 samples instead of full 40)")
    parser.add_argument("--delay", type=float, default=1.0,
                        help="Seconds between API calls (default: 1.0)")
    parser.add_argument("--output", type=str, default=None,
                        help="Override output directory (default: eval_pipeline_results/)")
    parser.add_argument("--no-save", action="store_true",
                        help="Don't save results to disk")
    args = parser.parse_args()

    benchmark = QUICK_BENCHMARK if args.quick else BENCHMARK
    report = run_eval(args.url, benchmark, delay_s=args.delay)
    report.print_report()

    if not args.no_save:
        output_dir = Path(args.output) if args.output else Path(__file__).parent.parent / "evals" / "eval_pipeline_results"
        save_results(report, output_dir)


if __name__ == "__main__":
    main()
