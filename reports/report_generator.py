"""
Report Generator - FR-10
Produces Console, TXT, and JSON reports.
"""

import json
import os
from datetime import datetime

from colorama import Fore, Style, init

init(autoreset=True)

# Color map for risk levels
COLOR_MAP = {
    "CRITICAL": Fore.RED + Style.BRIGHT,
    "HIGH": Fore.RED,
    "MEDIUM": Fore.YELLOW,
    "LOW": Fore.YELLOW,
    "SAFE": Fore.GREEN,
}

SEPARATOR = "=" * 70
THIN_SEP  = "-" * 70


class ReportGenerator:
    """Renders scan results as console output, TXT, or JSON files."""

    def __init__(self, url: str, analyzer_results: list, risk: dict):
        self.url = url
        self.analyzer_results = analyzer_results
        self.risk = risk
        self.timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # ------------------------------------------------------------------
    # Public methods
    # ------------------------------------------------------------------

    def print_console(self):
        """Print a formatted, colorized report to the terminal."""
        score  = self.risk["score"]
        level  = self.risk["level"]
        color  = COLOR_MAP.get(level, Fore.WHITE)

        print()
        print(Fore.CYAN + SEPARATOR)
        print(Fore.CYAN + "  PHISHING DETECTION REPORT")
        print(Fore.CYAN + SEPARATOR)
        print(f"  URL       : {self.url}")
        print(f"  Scanned   : {self.timestamp}")
        print(Fore.CYAN + THIN_SEP)

        # Overall risk
        print(f"  RISK SCORE: {color}{score}/100")
        print(f"  RISK LEVEL: {color}{level}")
        print(Fore.CYAN + THIN_SEP)

        # Score breakdown
        print(Fore.WHITE + Style.BRIGHT + "  Score Breakdown:")
        for name, info in self.risk["breakdown"].items():
            bar = self._bar(info["raw_score"])
            print(
                f"    {name:<35} raw={info['raw_score']:>3}  "
                f"weighted={info['weighted_score']:>5}  {bar}"
            )

        print(Fore.CYAN + THIN_SEP)

        # Per-analyzer findings
        print(Fore.WHITE + Style.BRIGHT + "  Detailed Findings:")
        for result in self.analyzer_results:
            findings = result.get("findings", [])
            analyzer = result.get("analyzer", "")
            print(f"\n  [{analyzer}]")
            if findings:
                for f in findings:
                    print(f"    {Fore.YELLOW}• {f}")
            else:
                print(f"    {Fore.GREEN}✓ No issues detected")

        print()
        print(Fore.CYAN + SEPARATOR)
        verdict = self._verdict(level)
        print(f"  VERDICT: {color}{verdict}")
        print(Fore.CYAN + SEPARATOR)
        print()

    def save_txt(self, output_path: str):
        """Write a plain-text report to the given file path."""
        lines = self._build_text_lines()
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        print(Fore.GREEN + f"[✓] TXT report saved: {output_path}")

    def save_json(self, output_path: str):
        """Write a structured JSON report to the given file path."""
        data = {
            "scan_info": {
                "url": self.url,
                "timestamp": self.timestamp,
            },
            "risk": self.risk,
            "analyzer_results": self.analyzer_results,
        }
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, default=str)
        print(Fore.GREEN + f"[✓] JSON report saved: {output_path}")

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _bar(self, score: int, width: int = 20) -> str:
        """Return a simple ASCII progress bar for a 0–100 score."""
        filled = int((score / 100) * width)
        color = (
            Fore.RED if score >= 60
            else Fore.YELLOW if score >= 30
            else Fore.GREEN
        )
        return color + "█" * filled + Fore.WHITE + "░" * (width - filled)

    def _verdict(self, level: str) -> str:
        verdicts = {
            "CRITICAL": "This URL is almost certainly a phishing site. DO NOT visit it.",
            "HIGH":     "This URL shows strong phishing indicators. Avoid it.",
            "MEDIUM":   "This URL shows some suspicious traits. Proceed with caution.",
            "LOW":      "This URL shows minor anomalies. Generally likely safe.",
            "SAFE":     "No significant phishing indicators detected.",
        }
        return verdicts.get(level, "Unknown")

    def _build_text_lines(self) -> list:
        lines = [
            SEPARATOR,
            "PHISHING DETECTION REPORT",
            SEPARATOR,
            f"URL       : {self.url}",
            f"Scanned   : {self.timestamp}",
            THIN_SEP,
            f"RISK SCORE: {self.risk['score']}/100",
            f"RISK LEVEL: {self.risk['level']}",
            THIN_SEP,
            "Score Breakdown:",
        ]
        for name, info in self.risk["breakdown"].items():
            lines.append(
                f"  {name:<35} raw={info['raw_score']:>3}  "
                f"weighted={info['weighted_score']:>5}"
            )
        lines.append(THIN_SEP)
        lines.append("Detailed Findings:")
        for result in self.analyzer_results:
            lines.append(f"\n[{result.get('analyzer', '')}]")
            findings = result.get("findings", [])
            if findings:
                for f in findings:
                    lines.append(f"  • {f}")
            else:
                lines.append("  ✓ No issues detected")
        lines.append("")
        lines.append(SEPARATOR)
        lines.append(f"VERDICT: {self._verdict(self.risk['level'])}")
        lines.append(SEPARATOR)
        return lines
