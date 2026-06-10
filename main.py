"""
CLI-Based Phishing Detection System
====================================
Usage:
  python main.py <URL> [options]

Examples:
  python main.py https://example.com
  python main.py http://192.168.1.1/login --no-redirect
  python main.py https://suspicious-site.tk --report-txt report.txt --report-json report.json
"""

import argparse
import sys
from urllib.parse import urlparse

from colorama import Fore, Style, init

from analyzers import (
    DomainAnalyzer,
    IPAnalyzer,
    LengthAnalyzer,
    RedirectAnalyzer,
    BlacklistChecker,
    HTTPSValidator,
    CharacterAnalyzer,
)
from scoring import RiskScorer
from reports import ReportGenerator

init(autoreset=True)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def validate_url(url: str) -> str:
    """Ensure the URL has a scheme; default to https if missing."""
    parsed = urlparse(url)
    if not parsed.scheme:
        url = "https://" + url
        parsed = urlparse(url)
    if not parsed.netloc:
        print(Fore.RED + f"[✗] Invalid URL: '{url}'. Please provide a valid URL.")
        sys.exit(1)
    return url


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phish-detect",
        description="CLI-Based Phishing Detection System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py https://example.com
  python main.py paypal-login-secure.tk --report-txt out.txt
  python main.py http://192.168.0.1/verify --no-redirect --report-json scan.json
        """,
    )

    parser.add_argument(
        "url",
        help="The URL to analyze",
    )
    parser.add_argument(
        "--no-redirect",
        action="store_true",
        help="Skip redirect chain analysis (faster, no HTTP request made)",
    )
    parser.add_argument(
        "--report-txt",
        metavar="FILE",
        help="Save a plain-text report to FILE",
    )
    parser.add_argument(
        "--report-json",
        metavar="FILE",
        help="Save a JSON report to FILE",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress console output (useful when only saving reports)",
    )
    return parser


# ---------------------------------------------------------------------------
# Core scan logic
# ---------------------------------------------------------------------------

def run_scan(url: str, skip_redirect: bool = False) -> tuple:
    """
    Run all analyzers against the URL.
    Returns (analyzer_results, risk_dict).
    """
    spinner_items = [
        ("Domain Analysis       ", lambda: DomainAnalyzer(url).analyze()),
        ("IP Detection          ", lambda: IPAnalyzer(url).analyze()),
        ("Length Analysis       ", lambda: LengthAnalyzer(url).analyze()),
        ("Blacklist Check       ", lambda: BlacklistChecker(url).analyze()),
        ("HTTPS Validation      ", lambda: HTTPSValidator(url).analyze()),
        ("Character Analysis    ", lambda: CharacterAnalyzer(url).analyze()),
    ]

    if not skip_redirect:
        spinner_items.insert(3, (
            "Redirect Analysis     ",
            lambda: RedirectAnalyzer(url).analyze()
        ))

    results = []
    for label, fn in spinner_items:
        print(Fore.CYAN + f"  [→] Running {label.strip()}...", end="\r")
        try:
            result = fn()
        except Exception as e:
            result = {
                "analyzer": label.strip(),
                "score": 0,
                "findings": [f"Analyzer error: {e}"],
            }
        results.append(result)
        status_color = Fore.RED if result["score"] > 0 else Fore.GREEN
        print(
            status_color
            + f"  [{'!' if result['score'] > 0 else '✓'}] {label.strip():<25}"
            + f"  score={result['score']}"
            + " " * 20  # clear any trailing chars
        )

    # If redirect was skipped, inject a placeholder so the scorer has all keys
    if skip_redirect:
        results.append({
            "analyzer": "Redirect Analysis",
            "score": 0,
            "findings": ["Redirect analysis skipped (--no-redirect flag)"],
        })

    risk = RiskScorer(results).calculate()
    return results, risk


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = build_arg_parser()
    args = parser.parse_args()

    url = validate_url(args.url)

    print()
    print(Fore.CYAN + Style.BRIGHT + "  Phishing Detection System v1.0")
    print(Fore.CYAN + f"  Target: {url}")
    print(Fore.CYAN + "  " + "=" * 60)
    print()

    results, risk = run_scan(url, skip_redirect=args.no_redirect)

    reporter = ReportGenerator(url, results, risk)

    if not args.quiet:
        reporter.print_console()

    if args.report_txt:
        reporter.save_txt(args.report_txt)

    if args.report_json:
        reporter.save_json(args.report_json)

    # Exit with non-zero code when risk is HIGH or CRITICAL
    if risk["level"] in ("HIGH", "CRITICAL"):
        sys.exit(2)
    sys.exit(0)


if __name__ == "__main__":
    main()
