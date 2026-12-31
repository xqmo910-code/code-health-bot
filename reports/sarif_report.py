"""SARIF rapor — GitHub Code Scanning uyumlu SARIF 2.1.0."""

import json
import os
from typing import Any, Dict
from reports.base_report import BaseReport

_TOOL_NAME = "code-health-bot"
_TOOL_VERSION = "1.0.0"
_SEVERITY_MAP = {'critical': 'error', 'high': 'error', 'medium': 'warning',
                 'low': 'note', 'info': 'note'}
_RULE_DESCRIPTIONS = {
    'Q001': 'Dosya çok uzun', 'Q002': 'Fonksiyon çok uzun',
    'Q003': 'Çok fazla parametre', 'Q004': 'Yüksek cyclomatic complexity',
    'Q005': 'Çok derin iç içe yapı', 'Q006': 'Boş fonksiyon',
    'SEC001': 'Gizli anahtar tespit edildi', 'SEC002': 'Riskli fonksiyon kullanımı',
    'SEC003': 'SQL injection riski', 'SEC004': 'Zayıf kripto algoritması',
    'PERF001': 'Döngüde string birleştirme', 'PERF002': 'N+1 sorgu kalıbı',
    'PERF003': 'Global değişken', 'PERF004': 'Wildcard import',
    'TEST001': 'Düşük test kapsamı', 'TEST002': 'Düşük assertion oranı',
    'DUP001': 'Dosya içi duplikasyon', 'DUP002': 'Benzer fonksiyonlar',
    'DUP003': 'Çapraz dosya duplikasyonu', 'DEP001': 'Sabitlenmemiş versiyon',
    'DEP002': 'Bilinen güvenlik açığı', 'DEP004': 'Döngüsel bağımlılık',
    'DEP005': 'Kullanılmayan import'}


class SARIFReport(BaseReport):
    def generate(self, results: Dict[str, Any], output_path: str) -> str:
        rules, sarif_results = {}, []
        for analyzer_name, result_data in results.items():
            for issue in result_data.get('issues', []):
                rule_id = issue.get('rule', '')
                sev = issue.get('severity', 'low')
                loc = {"physicalLocation": {
                    "artifactLocation": {"uri": issue.get('file', '')},
                    "region": {"startLine": issue.get('line', 1),
                               "startColumn": issue.get('column', 0) or 1}}}
                sarif_result = {
                    "ruleId": rule_id, "level": _SEVERITY_MAP.get(sev, 'warning'),
                    "message": {"text": issue.get('message', '')},
                    "locations": [loc],
                    "properties": {"analyzer": analyzer_name, "severity": sev}}
                suggestion = issue.get('suggestion', '')
                if suggestion:
                    sarif_result['message']['text'] += f" — {suggestion}"
                sarif_results.append(sarif_result)
                if rule_id and rule_id not in rules:
                    rules[rule_id] = {"id": rule_id,
                        "shortDescription": {"text": _RULE_DESCRIPTIONS.get(rule_id, rule_id)},
                        "defaultConfiguration": {"level": "warning"}}
        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": _TOOL_NAME, "version": _TOOL_VERSION,
                "informationUri": "https://github.com/code-health-bot/code-health-bot",
                "rules": list(rules.values())}},
                "results": sarif_results}]}
        os.makedirs(os.path.dirname(output_path) or '.', exist_ok=True)
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(sarif, f, indent=2, ensure_ascii=False)
        return output_path
