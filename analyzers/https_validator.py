"""
HTTPS Validator - FR-7
Verifies SSL certificate validity and HTTPS usage.
"""

import ssl
import socket
from urllib.parse import urlparse
from datetime import datetime, timezone


REQUEST_TIMEOUT = 8


class HTTPSValidator:
    """Validates HTTPS usage and SSL certificate details."""

    def __init__(self, url: str):
        self.url = url
        self.parsed = urlparse(url)
        self.scheme = self.parsed.scheme.lower()
        self.host = self.parsed.hostname or ""
        self.port = self.parsed.port or (443 if self.scheme == "https" else 80)
        self.findings = []
        self.score = 0

    def analyze(self) -> dict:
        self._check_scheme()
        if self.scheme == "https":
            self._validate_ssl_certificate()
        return {
            "analyzer": "HTTPS Validation",
            "scheme": self.scheme,
            "score": self.score,
            "findings": self.findings,
        }

    def _check_scheme(self):
        """Flag non-HTTPS URLs."""
        if self.scheme != "https":
            self.findings.append(
                f"URL does not use HTTPS (scheme: '{self.scheme}')"
            )
            self.score += 20

    def _validate_ssl_certificate(self):
        """Retrieve and validate the SSL certificate."""
        try:
            context = ssl.create_default_context()
            with socket.create_connection(
                (self.host, self.port), timeout=REQUEST_TIMEOUT
            ) as sock:
                with context.wrap_socket(sock, server_hostname=self.host) as ssock:
                    cert = ssock.getpeercert()

            self._check_cert_expiry(cert)
            self._check_cert_hostname(cert)

        except ssl.SSLCertVerificationError as e:
            self.findings.append(f"SSL certificate verification failed: {e.reason}")
            self.score += 25
        except ssl.SSLError as e:
            self.findings.append(f"SSL error: {e}")
            self.score += 20
        except socket.timeout:
            self.findings.append("SSL check timed out")
        except Exception as e:
            self.findings.append(f"SSL check skipped: {e}")

    def _check_cert_expiry(self, cert: dict):
        """Check if the certificate is expired or near expiry."""
        not_after = cert.get("notAfter")
        if not_after:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            expiry = expiry.replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            days_left = (expiry - now).days

            if days_left < 0:
                self.findings.append(
                    f"SSL certificate EXPIRED {abs(days_left)} day(s) ago"
                )
                self.score += 30
            elif days_left < 7:
                self.findings.append(
                    f"SSL certificate expiring very soon: {days_left} day(s) left"
                )
                self.score += 15
            elif days_left < 30:
                self.findings.append(
                    f"SSL certificate expiring soon: {days_left} day(s) left"
                )
                self.score += 5
            else:
                self.findings.append(
                    f"SSL certificate valid for {days_left} more day(s)"
                )

    def _check_cert_hostname(self, cert: dict):
        """Verify certificate subject matches the requested hostname."""
        subject = dict(x[0] for x in cert.get("subject", []))
        cn = subject.get("commonName", "")
        san_list = [
            name
            for type_, name in cert.get("subjectAltName", [])
            if type_ == "DNS"
        ]

        hostname = self.host.lower()
        matched = False

        all_names = san_list if san_list else [cn]
        for name in all_names:
            name = name.lower()
            if name == hostname:
                matched = True
                break
            if name.startswith("*.") and hostname.endswith(name[1:]):
                matched = True
                break

        if not matched and (cn or san_list):
            self.findings.append(
                f"Certificate hostname mismatch: cert covers '{cn or san_list}' "
                f"but request is for '{hostname}'"
            )
            self.score += 20
