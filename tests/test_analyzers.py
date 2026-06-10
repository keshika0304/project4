"""
Unit tests for individual analyzers.
Run with:  python -m pytest tests/ -v
"""

import pytest
from analyzers.domain_analyzer import DomainAnalyzer
from analyzers.ip_analyzer import IPAnalyzer
from analyzers.length_analyzer import LengthAnalyzer
from analyzers.character_analyzer import CharacterAnalyzer
from analyzers.https_validator import HTTPSValidator
from scoring.risk_scorer import RiskScorer


# ---------------------------------------------------------------------------
# DomainAnalyzer
# ---------------------------------------------------------------------------

class TestDomainAnalyzer:
    def test_suspicious_keywords_flagged(self):
        r = DomainAnalyzer("http://login-secure-paypal.com/verify").analyze()
        assert r["score"] > 0
        assert any("keyword" in f.lower() or "typosquat" in f.lower() for f in r["findings"])

    def test_clean_domain_low_score(self):
        r = DomainAnalyzer("https://github.com").analyze()
        # Should not flag github.com for suspicious keywords (no brand impersonation)
        assert r["score"] < 20

    def test_suspicious_tld(self):
        r = DomainAnalyzer("http://freeprize.tk/win").analyze()
        assert any(".tk" in f for f in r["findings"])
        assert r["score"] > 0

    def test_deep_subdomains(self):
        r = DomainAnalyzer("http://a.b.c.d.malicious.com").analyze()
        assert any("subdomain" in f.lower() for f in r["findings"])


# ---------------------------------------------------------------------------
# IPAnalyzer
# ---------------------------------------------------------------------------

class TestIPAnalyzer:
    def test_ipv4_detected(self):
        r = IPAnalyzer("http://192.168.1.1/phish").analyze()
        assert r["score"] >= 30
        assert any("IPv4" in f for f in r["findings"])

    def test_domain_not_flagged(self):
        r = IPAnalyzer("https://google.com").analyze()
        assert r["score"] == 0
        assert r["findings"] == []

    def test_private_ip_extra_score(self):
        r = IPAnalyzer("http://10.0.0.1/login").analyze()
        assert r["score"] >= 40


# ---------------------------------------------------------------------------
# LengthAnalyzer
# ---------------------------------------------------------------------------

class TestLengthAnalyzer:
    def test_short_url_low_score(self):
        r = LengthAnalyzer("https://google.com").analyze()
        assert r["score"] == 0

    def test_long_url_flagged(self):
        long_url = "https://example.com/" + "a" * 90
        r = LengthAnalyzer(long_url).analyze()
        assert r["score"] > 0
        assert any("long" in f.lower() for f in r["findings"])


# ---------------------------------------------------------------------------
# CharacterAnalyzer
# ---------------------------------------------------------------------------

class TestCharacterAnalyzer:
    def test_at_symbol_flagged(self):
        r = CharacterAnalyzer("http://evil.com@good.com/").analyze()
        assert r["score"] >= 20
        assert any("@" in f for f in r["findings"])

    def test_punycode_flagged(self):
        r = CharacterAnalyzer("https://xn--pypl-9na.com").analyze()
        assert any("punycode" in f.lower() or "xn--" in f for f in r["findings"])

    def test_clean_url_no_flags(self):
        r = CharacterAnalyzer("https://github.com/user/repo").analyze()
        assert r["score"] == 0


# ---------------------------------------------------------------------------
# HTTPSValidator
# ---------------------------------------------------------------------------

class TestHTTPSValidator:
    def test_http_flagged(self):
        r = HTTPSValidator("http://example.com").analyze()
        assert r["score"] >= 20
        assert any("https" in f.lower() for f in r["findings"])

    def test_https_no_scheme_penalty(self):
        r = HTTPSValidator("https://example.com").analyze()
        # Scheme check should pass; SSL check may or may not add findings
        scheme_findings = [f for f in r["findings"] if "does not use HTTPS" in f]
        assert len(scheme_findings) == 0


# ---------------------------------------------------------------------------
# RiskScorer
# ---------------------------------------------------------------------------

class TestRiskScorer:
    def _make_results(self, scores: dict) -> list:
        return [{"analyzer": k, "score": v, "findings": []} for k, v in scores.items()]

    def test_zero_scores_gives_zero(self):
        results = self._make_results({
            "Domain Analysis": 0,
            "IP-Based URL Detection": 0,
            "URL Length Analysis": 0,
            "Redirect Analysis": 0,
            "Blacklist Verification": 0,
            "HTTPS Validation": 0,
            "Suspicious Character Detection": 0,
        })
        risk = RiskScorer(results).calculate()
        assert risk["score"] == 0
        assert risk["level"] == "SAFE"

    def test_high_blacklist_score(self):
        results = self._make_results({
            "Domain Analysis": 0,
            "IP-Based URL Detection": 0,
            "URL Length Analysis": 0,
            "Redirect Analysis": 0,
            "Blacklist Verification": 100,
            "HTTPS Validation": 0,
            "Suspicious Character Detection": 0,
        })
        risk = RiskScorer(results).calculate()
        assert risk["score"] == 25  # 100 * 0.25 weight
        assert risk["level"] in ("LOW", "MEDIUM")

    def test_all_max_scores_gives_100(self):
        results = self._make_results({
            "Domain Analysis": 100,
            "IP-Based URL Detection": 100,
            "URL Length Analysis": 100,
            "Redirect Analysis": 100,
            "Blacklist Verification": 100,
            "HTTPS Validation": 100,
            "Suspicious Character Detection": 100,
        })
        risk = RiskScorer(results).calculate()
        assert risk["score"] == 100
        assert risk["level"] == "CRITICAL"

    def test_score_capped_at_100(self):
        results = self._make_results({
            "Domain Analysis": 200,  # intentionally over 100
            "IP-Based URL Detection": 0,
            "URL Length Analysis": 0,
            "Redirect Analysis": 0,
            "Blacklist Verification": 0,
            "HTTPS Validation": 0,
            "Suspicious Character Detection": 0,
        })
        risk = RiskScorer(results).calculate()
        assert risk["score"] <= 100
