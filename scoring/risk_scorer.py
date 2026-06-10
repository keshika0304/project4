"""
Risk Scorer - FR-9
Aggregates scores from all analyzers into a single 0–100 risk score.
"""


# Weights assigned to each analyzer (must sum to 1.0)
ANALYZER_WEIGHTS = {
    "Domain Analysis": 0.20,
    "IP-Based URL Detection": 0.15,
    "URL Length Analysis": 0.05,
    "Redirect Analysis": 0.15,
    "Blacklist Verification": 0.25,
    "HTTPS Validation": 0.10,
    "Suspicious Character Detection": 0.10,
}

# Risk level thresholds
RISK_LEVELS = [
    (80, "CRITICAL", "red"),
    (60, "HIGH", "red"),
    (40, "MEDIUM", "yellow"),
    (20, "LOW", "yellow"),
    (0,  "SAFE", "green"),
]


class RiskScorer:
    """Calculates an overall phishing risk score from analyzer results."""

    def __init__(self, analyzer_results: list):
        self.results = analyzer_results

    def calculate(self) -> dict:
        """Return the weighted aggregate risk score and level."""
        raw_scores = {}
        for result in self.results:
            name = result.get("analyzer")
            score = result.get("score", 0)
            raw_scores[name] = score

        # Weighted sum — each analyzer score is already 0–100
        total = 0.0
        breakdown = {}
        for name, weight in ANALYZER_WEIGHTS.items():
            raw = raw_scores.get(name, 0)
            # Cap individual scores at 100
            capped = min(raw, 100)
            weighted = capped * weight
            breakdown[name] = {
                "raw_score": capped,
                "weight": weight,
                "weighted_score": round(weighted, 2),
            }
            total += weighted

        final_score = min(int(round(total)), 100)
        level, color = self._get_level(final_score)

        return {
            "score": final_score,
            "level": level,
            "color": color,
            "breakdown": breakdown,
        }

    def _get_level(self, score: int) -> tuple:
        for threshold, level, color in RISK_LEVELS:
            if score >= threshold:
                return level, color
        return "SAFE", "green"
