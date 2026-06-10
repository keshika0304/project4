"""
IP Analyzer - FR-3
Detects URLs that use raw IP addresses instead of domain names.
"""

import ipaddress
import re
from urllib.parse import urlparse


class IPAnalyzer:
    """Detects IP-based URLs."""

    def __init__(self, url: str):
        self.url = url
        self.parsed = urlparse(url)
        self.host = self.parsed.hostname or ""
        self.findings = []
        self.score = 0

    def analyze(self) -> dict:
        self._check_ip_address()
        return {
            "analyzer": "IP-Based URL Detection",
            "host": self.host,
            "score": self.score,
            "findings": self.findings,
        }

    def _check_ip_address(self):
        """Check whether the host is a raw IPv4 or IPv6 address."""
        try:
            addr = ipaddress.ip_address(self.host)
            if isinstance(addr, ipaddress.IPv4Address):
                self.findings.append(
                    f"URL uses a raw IPv4 address ({self.host}) instead of a domain name"
                )
            elif isinstance(addr, ipaddress.IPv6Address):
                self.findings.append(
                    f"URL uses a raw IPv6 address ({self.host}) instead of a domain name"
                )
            self.score += 30

            # Additional check: private / reserved ranges are extra suspicious in web URLs
            if addr.is_private:
                self.findings.append(
                    "IP address is in a private/reserved range — likely spoofed or internal redirect"
                )
                self.score += 10
        except ValueError:
            # Host is not an IP address — fine
            pass
