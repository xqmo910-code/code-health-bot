"""JSON rapor oluşturucu."""

import json
import os
from typing import Any, Dict
from reports.base_report import BaseReport


class JSONReport(BaseReport):
    def generate(self, results: Dict[str, Any], output_path: str) -> str:
        overall = self._get_overall_score(results)
        issue_counts = self._count_total_issues(results)
        report_data = {
            "meta": {"project_name": self.project_name, "timestamp": self.timestamp,
                     "tool_version": "1.0.0"},
            "overall": {"score": overall, "grade": self._get_health_label(overall),
                        "total_issues": sum(issue_counts.values()),
                        "issue_breakdown": issue_counts},
            "analyzers": {}}
        for name, result in results.items():
            report_data["analyzers"][name] = {
                "score": result.get('score', 0),
                "files_analyzed": result.get('files_analyzed', 0),
                "execution_time": result.get('execution_time', 0),
                "summary": result.get('summary', {}),
                "metrics": result.get('metrics', {}),
                "issues": result.get('issues', [])}
        os.makedirs(os.path.dirname(output_path) or '.', exist_ok=True)
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2, ensure_ascii=False, default=str)
        return output_path
