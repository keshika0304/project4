"""
Blacklist Checker - FR-6
Checks the URL against a local blacklist file and an external threat feed.
"""

import os
import requests
from urllib.parse import urlparse


LOCAL_BLACKLIST_PATH = os.path.join(
    os.path.dirname(__file__), "..", "data", "blacklist.txt"
)

# PhishTank public feed (no API key required for basic usage)
PHISHTANK_URL = "https://data.phishtank.com/data/online-valid.json"

REQUEST_TIMEOUT = 8


class BlacklistChecker:
    """Checks URLs against local and external blacklists."""

    def __init__(self, url: str):
        self.url = url
        self.parsed = urlparse(url)
        self.domain = self.parsed.netloc.lower()
        if ":" in self.domain:
            self.domain = self.domain.split(":")[0]
        self.findings = []
        self.score = 0

    def analyze(self) -> dict:
        self._check_local_blacklist()
        self._check_external_blacklist()
        return {
            "analyzer": "Blacklist Verification",
            "domain": self.domain,
            "score": self.score,
            "findings": self.findings,
        }

    def _load_local_blacklist(self) -> list:
        """Load entries from the local blacklist file."""
        try:
            path = os.path.normpath(LOCAL_BLACKLIST_PATH)
            with open(path, "r", encoding="utf-8") as f:
                return [
                    line.strip().lower()
                    for line in f
                    if line.strip() and not line.startswith("#")
                ]
        except FileNotFoundError:
            return []

    def _check_local_blacklist(self):
        """Match domain against the local blacklist."""
        blacklist = self._load_local_blacklist()
        for entry in blacklist:
            if self.domain == entry or self.domain.endswith("." + entry):
                self.findings.append(
                    f"Domain '{self.domain}' found in LOCAL blacklist"
                )
                self.score += 50
                return

    def _check_external_blacklist(self):
        """
        Query OpenPhish (free, no auth) for known phishing URLs.
        Falls back gracefully if the feed is unavailable.
        """
        try:
            response = requests.get(
                "https://openphish.com/feed.txt",
                timeout=REQUEST_TIMEOUT,
                headers={"User-Agent": "PhishingDetector/1.0"},
            )
            if response.status_code == 200:
                feed = response.text.lower()
                if self.domain in feed or self.url.lower() in feed:
                    self.findings.append(
                        f"URL/domain found in OpenPhish external feed"
                    )
                    self.score += 50
                else:
                    self.findings.append("Not found in OpenPhish external feed")
            else:
                self.findings.append(
                    f"External blacklist unavailable (HTTP {response.status_code})"
                )
        except Exception:
            self.findings.append(
                "External blacklist check skipped (network unavailable)"
            )
