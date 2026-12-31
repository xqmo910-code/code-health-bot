"""Temel rapor sınıfı."""

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict
from utils.metrics import MetricsCalculator


class BaseReport(ABC):
    def __init__(self, project_name: str = "Proje"):
        self.project_name = project_name
        self.timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._calculator = MetricsCalculator()

    @abstractmethod
    def generate(self, results: Dict[str, Any], output_path: str) -> str:
        pass

    def _get_overall_score(self, results):
        return self._calculator.calculate_overall_score(
            {k: v.get('score', 100) for k, v in results.items()})

    def _get_health_emoji(self, score):
        return self._calculator.get_health_emoji(score)

    def _get_health_label(self, score):
        return self._calculator.get_health_grade(score)

    def _count_total_issues(self, results):
        counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
        for result in results.values():
            for sev, count in result.get('summary', {}).items():
                counts[sev] = counts.get(sev, 0) + count
        return counts
