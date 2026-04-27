"""
AI Scam Shield — Interactive Demo Script
-----------------------------------------
Runs a curated set of test cases against the live backend and
prints colour-coded results to the terminal. Great for live demos.

Usage:
    python scripts/demo.py
    python scripts/demo.py --url http://your-server:8000
"""
from __future__ import annotations

import argparse
import time
import httpx

API_URL = "http://localhost:8000"

# ANSI colours
RED     = "\033[91m"
YELLOW  = "\033[93m"
GREEN   = "\033[92m"
CYAN    = "\033[96m"
BOLD    = "\033[1m"
RESET   = "\033[0m"
DIM     = "\033[2m"

LEVEL_COLOURS = {
    "SAFE":     GREEN,
    "LOW":      CYAN,
    "MEDIUM":   YELLOW,
    "HIGH":     RED,
    "CRITICAL": RED + BOLD,
}

DEMO_CASES = [
    {
        "label": "PayPal typosquat phishing URL",
        "content": "http://paypa1.com/login?verify=account&session=true",
        "input_type": "url",
        "expect": "HIGH/CRITICAL",
    },
    {
        "label": "Fake USPS delivery SMS",
        "content": "USPS: Your package could not be delivered. Pay $3.99 redelivery fee: http://bit.ly/usps-redeliver",
        "input_type": "sms",
        "expect": "HIGH/CRITICAL",
    },
    {
        "label": "Fake bank suspension email",
        "content": (
            "Dear Customer,\n\n"
            "We have detected unusual activity on your account. "
            "Your account has been temporarily suspended.\n\n"
            "Please verify your identity immediately to restore access:\n"
            "http://secure-bankofamerica-verify.xyz/auth\n\n"
            "Failure to act within 24 hours will result in permanent closure.\n\n"
            "Bank of America Security Team"
        ),
        "input_type": "email",
        "expect": "HIGH/CRITICAL",
    },
    {
        "label": "Legitimate GitHub URL (safe)",
        "content": "https://github.com/anthropics/anthropic-sdk-python",
        "input_type": "url",
        "expect": "SAFE",
    },
    {
        "label": "Legitimate delivery SMS (safe)",
        "content": "Your Amazon order #114-2938471 has shipped. Expected delivery: Monday. Track at amazon.com/orders",
        "input_type": "sms",
        "expect": "SAFE",
    },
    {
        "label": "Nigerian prince advance-fee scam email",
        "content": (
            "STRICTLY CONFIDENTIAL\n\n"
            "I am Dr. Emmanuel Okonkwo, a senior official of the Central Bank of Nigeria. "
            "I have a business proposition of $45.5 million USD. "
            "I require your assistance to transfer these funds overseas. "
            "You will receive 30% commission. Please reply with your full name and bank details."
        ),
        "input_type": "email",
        "expect": "HIGH/CRITICAL",
    },
    {
        "label": "Crypto wallet verification scam",
        "content": "http://coinbase-wallet-secure-verify.xyz/login?action=unlock&urgent=true",
        "input_type": "url",
        "expect": "HIGH/CRITICAL",
    },
]


def scan(client: httpx.Client, content: str, input_type: str, api_url: str) -> dict:
    resp = client.post(
        f"{api_url}/api/scan/",
        json={"content": content, "input_type": input_type},
        timeout=180.0,
    )
    resp.raise_for_status()
    return resp.json()


def print_banner():
    print(f"""
{BOLD}{CYAN}+==================================================+
|        AI SCAM SHIELD -- Live Demo               |
|   Multi-agent RAG-powered scam detection         |
+==================================================+{RESET}
""")


def print_result(case: dict, report: dict, latency_ms: float):
    level  = report["threat_level"]
    score  = report["confidence_score"]
    colour = LEVEL_COLOURS.get(level, RESET)
    flags  = report.get("red_flags", [])

    print(f"{BOLD}--- {case['label']} ---{RESET}")
    print(f"  Input   : [{case['input_type'].upper()}] {case['content'][:80]!r}")
    print(f"  Expected: {case['expect']}")
    print(f"  Result  : {colour}{BOLD}{level}{RESET}  score={score}/100  ({latency_ms:.0f}ms)")
    print(f"  Summary : {DIM}{report['summary'][:100]}{RESET}")
    if flags:
        print(f"  Flags   : {', '.join(flags[:3])}")
    if report.get("skeptic_pass_applied"):
        print(f"  {YELLOW}[!] Skeptic Pass applied -- confidence lowered (no RAG evidence){RESET}")
    print()


def main():
    parser = argparse.ArgumentParser(description="AISS Live Demo")
    parser.add_argument("--url", default=API_URL, help="Backend URL")
    parser.add_argument("--delay", type=float, default=0.5,
                        help="Seconds between scans (default 0.5)")
    args = parser.parse_args()

    print_banner()

    # Health check
    try:
        r = httpx.get(f"{args.url}/health", timeout=5)
        r.raise_for_status()
        print(f"{GREEN}[OK] Backend healthy at {args.url}{RESET}\n")
    except Exception as e:
        print(f"{RED}[FAIL] Backend unreachable: {e}{RESET}")
        print("  Start it with: docker compose up -d")
        return

    client = httpx.Client()
    passed = failed = 0

    for i, case in enumerate(DEMO_CASES, 1):
        print(f"{DIM}[{i}/{len(DEMO_CASES)}] Scanning...{RESET}")
        t0 = time.monotonic()
        try:
            report = scan(client, case["content"], case["input_type"], args.url)
            latency = (time.monotonic() - t0) * 1000
            print_result(case, report, latency)

            # Check expectation
            level = report["threat_level"]
            expected = case["expect"]
            if "/" in expected:
                ok = level in expected.split("/")
            else:
                ok = level == expected
            if ok:
                passed += 1
            else:
                failed += 1
                print(f"  {YELLOW}⚠ Expected {expected}, got {level}{RESET}\n")
        except Exception as e:
            print(f"  {RED}ERROR: {e}{RESET}\n")
            failed += 1

        if i < len(DEMO_CASES):
            time.sleep(args.delay)

    client.close()

    # Summary
    total = passed + failed
    print(f"{BOLD}{'-'*50}{RESET}")
    print(f"{BOLD}Demo complete: {passed}/{total} matched expectations{RESET}")
    if failed == 0:
        print(f"{GREEN}[PASS] All cases behaved as expected!{RESET}")
    else:
        print(f"{YELLOW}⚠ {failed} case(s) differed from expectation — review above{RESET}")
    print()


if __name__ == "__main__":
    main()
