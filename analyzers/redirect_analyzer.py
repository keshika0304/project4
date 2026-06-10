"""
Redirect Analyzer - FR-5
Detects excessive redirect chains by following the URL.
"""

import requests
from urllib.parse import urlparse


MAX_SAFE_REDIRECTS = 2
REQUEST_TIMEOUT = 10


class RedirectAnalyzer:
    """Follows URL redirects and flags excessive chains."""

    def __init__(self, url: str):
        self.url = url
        self.findings = []
        self.score = 0
        self.redirect_chain = []

    def analyze(self) -> dict:
        self._follow_redirects()
        return {
            "analyzer": "Redirect Analysis",
            "redirect_count": len(self.redirect_chain),
            "redirect_chain": self.redirect_chain,
            "score": self.score,
            "findings": self.findings,
        }

    def _follow_redirects(self):
        """Follow HTTP redirects and record each hop."""
        try:
            session = requests.Session()
            # Allow redirects so we can collect the history
            response = session.get(
                self.url,
                allow_redirects=True,
                timeout=REQUEST_TIMEOUT,
                headers={"User-Agent": "PhishingDetector/1.0"},
            )

            # requests stores the redirect history in response.history
            chain = [r.url for r in response.history] + [response.url]
            self.redirect_chain = chain
            redirect_count = len(response.history)

            if redirect_count > MAX_SAFE_REDIRECTS:
                self.findings.append(
                    f"Excessive redirect chain: {redirect_count} redirect(s) detected"
                )
                self.score += min(redirect_count * 5, 25)
                for i, hop in enumerate(chain):
                    self.findings.append(f"  Hop {i}: {hop}")
            elif redirect_count > 0:
                self.findings.append(
                    f"Redirect detected: {redirect_count} hop(s)"
                )
                self.score += redirect_count * 2

            # Cross-domain redirect is extra suspicious
            self._check_cross_domain_redirect(chain)

        except requests.exceptions.SSLError:
            self.findings.append("SSL/TLS error while following redirects")
            self.score += 10
        except requests.exceptions.ConnectionError:
            self.findings.append("Could not connect to URL (may be offline or invalid)")
        except requests.exceptions.Timeout:
            self.findings.append("Request timed out while following redirects")
        except Exception as e:
            self.findings.append(f"Redirect analysis error: {str(e)}")

    def _check_cross_domain_redirect(self, chain: list):
        """Flag redirects that cross to a completely different domain."""
        if len(chain) < 2:
            return
        origin = urlparse(chain[0]).netloc
        for hop in chain[1:]:
            dest = urlparse(hop).netloc
            if dest and dest != origin:
                self.findings.append(
                    f"Cross-domain redirect: '{origin}' → '{dest}'"
                )
                self.score += 10
                break
