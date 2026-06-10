"""
Character Analyzer - FR-8
Detects suspicious characters: @, excessive hyphens, encoded patterns, etc.
"""

import re
from urllib.parse import urlparse, unquote


class CharacterAnalyzer:
    """Inspects raw URL characters for phishing indicators."""

    def __init__(self, url: str):
        self.url = url
        self.parsed = urlparse(url)
        self.domain = self.parsed.netloc.lower()
        self.findings = []
        self.score = 0

    def analyze(self) -> dict:
        self._check_at_symbol()
        self._check_excessive_hyphens()
        self._check_percent_encoding()
        self._check_double_slash()
        self._check_punycode()
        self._check_numeric_chars_in_domain()
        self._check_special_chars_in_path()
        return {
            "analyzer": "Suspicious Character Detection",
            "score": self.score,
            "findings": self.findings,
        }

    def _check_at_symbol(self):
        """The '@' in a URL causes browsers to ignore everything before it."""
        if "@" in self.url:
            self.findings.append(
                "URL contains '@' symbol — browser ignores credentials before '@', "
                "which is a classic phishing trick"
            )
            self.score += 20

    def _check_excessive_hyphens(self):
        """Multiple hyphens in a domain can indicate typosquatting."""
        hyphen_count = self.domain.count("-")
        if hyphen_count > 3:
            self.findings.append(
                f"Excessive hyphens in domain: {hyphen_count} hyphens found in '{self.domain}'"
            )
            self.score += 10
        elif hyphen_count > 1:
            self.findings.append(
                f"Multiple hyphens in domain: {hyphen_count} hyphens in '{self.domain}'"
            )
            self.score += 5

    def _check_percent_encoding(self):
        """Heavy percent-encoding is used to obfuscate phishing URLs."""
        encoded_count = self.url.count("%")
        if encoded_count > 5:
            self.findings.append(
                f"Heavily percent-encoded URL: {encoded_count} encoded characters"
            )
            self.score += 15
        elif encoded_count > 2:
            self.findings.append(
                f"URL contains percent-encoded characters: {encoded_count} found"
            )
            self.score += 5

    def _check_double_slash(self):
        """Double slashes in the path can trick URL parsers."""
        path = self.parsed.path
        if "//" in path:
            self.findings.append(
                "Double slash '//' found in URL path — may be used to confuse parsers"
            )
            self.score += 10

    def _check_punycode(self):
        """Punycode domains (xn--) are used in homograph attacks."""
        if "xn--" in self.domain:
            self.findings.append(
                f"Punycode / internationalized domain detected: '{self.domain}' "
                "— possible homograph attack"
            )
            self.score += 25

    def _check_numeric_chars_in_domain(self):
        """Many digits in a domain can indicate randomly generated or IP-like names."""
        # Strip TLD for counting
        base = self.domain.split(".")[0]
        digits = sum(c.isdigit() for c in base)
        if digits > 4:
            self.findings.append(
                f"High number of digits in domain label: {digits} digit(s) in '{base}'"
            )
            self.score += 8

    def _check_special_chars_in_path(self):
        """Flag URL paths containing characters used in phishing redirects."""
        suspicious = re.findall(r"[<>\"'\\|{}^`\[\]]", self.url)
        if suspicious:
            unique = list(set(suspicious))
            self.findings.append(
                f"Special characters in URL: {unique}"
            )
            self.score += 10
