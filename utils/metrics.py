"""Metrik hesaplayıcı — skor, grade, maintainability."""

import math
from typing import Any, Dict

SEVERITY_WEIGHTS = {'critical': 25, 'high': 15, 'medium': 8, 'low': 3, 'info': 1}


def calculate_asymptotic_score(files_count: int, total_penalty: float) -> float:
    """Asimptotik sağlık skoru hesapla (0-100)."""
    pool = max(files_count * 10, 1)
    ratio = 1.0 - (1.0 / (1.0 + total_penalty / pool))
    return max(1.0, min(100.0, round(100.0 * (1.0 - ratio), 1)))


class MetricsCalculator:
    @staticmethod
    def calculate_overall_score(analyzer_scores: Dict[str, float],
                                weights: Dict[str, float] = None) -> float:
        if not analyzer_scores:
            return 0.0
        default_weights = {
            'quality': 0.25, 'security': 0.30, 'performance': 0.15,
            'test': 0.15, 'duplication': 0.10, 'dependency': 0.05}
        w = weights or default_weights
        total_weight = weighted_sum = 0
        for analyzer, score in analyzer_scores.items():
            weight = w.get(analyzer.lower(), 0.1)
            weighted_sum += score * weight
            total_weight += weight
        return round(weighted_sum / max(total_weight, 0.01), 1)

    @staticmethod
    def get_health_grade(score: float) -> str:
        if score >= 90: return "A+ (Mükemmel)"
        elif score >= 80: return "A (Çok İyi)"
        elif score >= 70: return "B (İyi)"
        elif score >= 60: return "C (Orta)"
        elif score >= 50: return "D (Zayıf)"
        return "F (Kritik)"

    @staticmethod
    def get_health_emoji(score: float) -> str:
        if score >= 80: return "🟢"
        elif score >= 60: return "🟡"
        elif score >= 40: return "🟠"
        return "🔴"

    @staticmethod
    def calculate_maintainability_index(loc: int, complexity: float,
                                        comment_ratio: float) -> float:
        if loc <= 0:
            return 100.0
        v = loc * max(complexity, 1)
        mi = 171 - 5.2 * math.log(max(v, 1)) - 0.23 * complexity - 16.2 * math.log(max(loc, 1))
        mi += comment_ratio * 0.5
        return max(0.0, min(100.0, mi))

    @staticmethod
    def calculate_code_churn_metrics(issue_counts: Dict[str, int]) -> Dict[str, Any]:
        total = sum(issue_counts.values())
        return {
            'total_issues': total,
            'critical_ratio': round(issue_counts.get('critical', 0) / max(total, 1) * 100, 1),
            'high_ratio': round(issue_counts.get('high', 0) / max(total, 1) * 100, 1)}

    @staticmethod
    def generate_score_breakdown(analyzer_results: list) -> Dict[str, Any]:
        return {result.get('analyzer', 'Unknown'): {
            'score': result.get('score', 0),
            'issues': result.get('summary', {}),
            'metrics': result.get('metrics', {})} for result in analyzer_results}
