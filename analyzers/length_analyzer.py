"""
Length Analyzer - FR-4
Flags unusually long URLs that may indicate phishing attempts.
"""

from urllib.parse import urlparse, parse_qs


# Thresholds based on common phishing research
SHORT_URL_THRESHOLD = 54
MEDIUM_URL_THRESHOLD = 75
LONG_URL_THRESHOLD = 100


class LengthAnalyzer:
    """Analyzes URL length for phishing indicators."""

    def __init__(self, url: str):
        self.url = url
        self.parsed = urlparse(url)
        self.findings = []
        self.score = 0

    def analyze(self) -> dict:
        self._check_total_length()
        self._check_path_depth()
        self._check_query_params()
        return {
            "analyzer": "URL Length Analysis",
            "url_length": len(self.url),
            "score": self.score,
            "findings": self.findings,
        }

    def _check_total_length(self):
        length = len(self.url)
        if length > LONG_URL_THRESHOLD:
            self.findings.append(
                f"Very long URL: {length} characters (threshold: {LONG_URL_THRESHOLD})"
            )
            self.score += 15
        elif length > MEDIUM_URL_THRESHOLD:
            self.findings.append(
                f"Long URL: {length} characters (threshold: {MEDIUM_URL_THRESHOLD})"
            )
            self.score += 8
        elif length > SHORT_URL_THRESHOLD:
            self.findings.append(
                f"Moderately long URL: {length} characters"
            )
            self.score += 3

    def _check_path_depth(self):
        """Flag URLs with many path segments."""
        path = self.parsed.path
        depth = len([p for p in path.split("/") if p])
        if depth > 5:
            self.findings.append(f"Deep URL path: {depth} segments")
            self.score += 5

    def _check_query_params(self):
        """Flag URLs with an excessive number of query parameters."""
        params = parse_qs(self.parsed.query)
        if len(params) > 5:
            self.findings.append(
                f"Many query parameters: {len(params)} found"
            )
            self.score += 5
