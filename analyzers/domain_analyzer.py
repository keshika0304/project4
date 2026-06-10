"""
Domain Analyzer - FR-2
Checks for suspicious keywords, typosquatting, unusual TLDs, and domain age.
"""

import re
from urllib.parse import urlparse
from datetime import datetime, timezone

# Brands commonly targeted by typosquatting / phishing
TARGETED_BRANDS = [
    "paypal", "google", "facebook", "amazon", "apple", "microsoft",
    "netflix", "instagram", "twitter", "linkedin", "dropbox", "github",
    "chase", "wellsfargo", "bankofamerica", "citibank", "ebay",
]

# Keywords that commonly appear in phishing URLs
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "secure", "update", "account",
    "banking", "password", "confirm", "support", "alert", "free",
    "offer", "prize", "winner", "lucky", "click", "urgent",
    "suspended", "limited", "validate", "recover",
]

# TLDs frequently abused in phishing campaigns
SUSPICIOUS_TLDS = [
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click",
    ".link", ".download", ".stream", ".win", ".loan", ".work",
    ".party", ".review", ".racing",
]

# Legitimate TLDs for reference (not flagged)
SAFE_TLDS = [".com", ".org", ".net", ".edu", ".gov", ".io", ".co"]


class DomainAnalyzer:
    """Analyzes the domain portion of a URL for phishing indicators."""

    def __init__(self, url: str):
        self.url = url
        self.parsed = urlparse(url)
        self.domain = self.parsed.netloc.lower()
        # Strip port if present
        if ":" in self.domain:
            self.domain = self.domain.split(":")[0]
        self.findings = []
        self.score = 0

    def analyze(self) -> dict:
        self._check_suspicious_keywords()
        self._check_typosquatting()
        self._check_unusual_tld()
        self._check_subdomain_depth()
        self._check_domain_age()

        return {
            "analyzer": "Domain Analysis",
            "domain": self.domain,
            "score": self.score,
            "findings": self.findings,
        }

    def _check_suspicious_keywords(self):
        """Flag domains that contain known phishing-bait keywords."""
        found = [kw for kw in SUSPICIOUS_KEYWORDS if kw in self.domain]
        if found:
            self.findings.append(
                f"Suspicious keywords in domain: {', '.join(found)}"
            )
            self.score += min(len(found) * 5, 20)

    def _check_typosquatting(self):
        """Detect brand names embedded in non-brand domains."""
        hits = []
        for brand in TARGETED_BRANDS:
            if brand in self.domain:
                # Simple heuristic: brand name present but domain is NOT brand.com
                if not self.domain.startswith(brand + ".") and not self.domain == brand:
                    hits.append(brand)
        if hits:
            self.findings.append(
                f"Possible typosquatting / brand impersonation: {', '.join(hits)}"
            )
            self.score += min(len(hits) * 10, 30)

    def _check_unusual_tld(self):
        """Flag domains with TLDs associated with free/abused registrars."""
        for tld in SUSPICIOUS_TLDS:
            if self.domain.endswith(tld):
                self.findings.append(f"Suspicious TLD detected: '{tld}'")
                self.score += 15
                break

    def _check_subdomain_depth(self):
        """Flag deeply nested subdomains (e.g. login.secure.paypal.evil.com)."""
        parts = self.domain.split(".")
        # More than 3 labels is suspicious (excluding www)
        effective = [p for p in parts if p != "www"]
        if len(effective) > 3:
            self.findings.append(
                f"Excessive subdomain depth: {len(effective)} labels in '{self.domain}'"
            )
            self.score += 10

    def _check_domain_age(self):
        """
        Attempt WHOIS lookup to check domain registration age.
        Very new domains (< 30 days) are suspicious.
        Gracefully skips if whois is unavailable or times out.
        """
        try:
            import whois  # python-whois

            w = whois.whois(self.domain)
            creation_date = w.creation_date
            if creation_date:
                if isinstance(creation_date, list):
                    creation_date = creation_date[0]
                # Make both timezone-aware for comparison
                now = datetime.now(timezone.utc)
                if creation_date.tzinfo is None:
                    creation_date = creation_date.replace(tzinfo=timezone.utc)
                age_days = (now - creation_date).days
                if age_days < 30:
                    self.findings.append(
                        f"Very new domain: registered {age_days} day(s) ago"
                    )
                    self.score += 20
                elif age_days < 180:
                    self.findings.append(
                        f"Relatively new domain: registered {age_days} day(s) ago"
                    )
                    self.score += 5
        except Exception:
            # WHOIS lookup failed — skip silently
            pass
