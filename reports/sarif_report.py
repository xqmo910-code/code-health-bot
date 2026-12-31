"""SARIF rapor — GitHub Code Scanning uyumlu SARIF 2.1.0."""

import json
import os
from typing import Any, Dict
from reports.base_report import BaseReport

_TOOL_NAME = "code-health-bot"
_TOOL_VERSION = "1.0.0"
_TOOL_URI = "https://github.com/xqmo910-code/code-health-bot"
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
    @staticmethod
    def _normalize_uri(raw_uri: str, fallback_uri: str) -> str:
        uri = (raw_uri or '').strip().replace('\\', '/')
        while uri.startswith('./'):
            uri = uri[2:]
        uri = uri.lstrip('/')
        # Proje geneli sentetik etiketleri (ör. "(proje geneli)") geçerli dosya URI'sine çevir
        if not uri or (uri.startswith('(') and uri.endswith(')')):
            return fallback_uri
        return uri

    @staticmethod
    def _pos_int(value: Any, minimum: int = 1) -> int:
        try:
            parsed = int(value)
        except (TypeError, ValueError):
            return minimum
        return max(parsed, minimum)

    @staticmethod
    def _find_fallback_uri(results: Dict[str, Any]) -> str:
        for result_data in results.values():
            for issue in result_data.get('issues', []):
                candidate = (issue.get('file') or '').strip().replace('\\', '/')
                while candidate.startswith('./'):
                    candidate = candidate[2:]
                if candidate and not (candidate.startswith('(') and candidate.endswith(')')):
                    return candidate.lstrip('/')
        for candidate in ('pyproject.toml', 'README.md'):
            if os.path.isfile(candidate):
                return candidate
        return 'README.md'

    def generate(self, results: Dict[str, Any], output_path: str) -> str:
        rules, sarif_results = {}, []
        fallback_uri = self._find_fallback_uri(results)
        for analyzer_name, result_data in results.items():
            for issue in result_data.get('issues', []):
                rule_id = issue.get('rule', '') or 'GENERIC'
                sev = issue.get('severity', 'low')
                start_line = self._pos_int(issue.get('line', 1), 1)
                start_col = self._pos_int(issue.get('column', 1), 1)
                uri = self._normalize_uri(issue.get('file', ''), fallback_uri)
                loc = {"physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": start_line,
                               "startColumn": start_col}}}
                sarif_result = {
                    "ruleId": rule_id, "level": _SEVERITY_MAP.get(sev, 'warning'),
                    "message": {"text": issue.get('message', '')},
                    "locations": [loc],
                    "properties": {"analyzer": analyzer_name, "severity": sev}}
                suggestion = issue.get('suggestion', '')
                if suggestion:
                    sarif_result['message']['text'] += f" — {suggestion}"
                sarif_results.append(sarif_result)
                if rule_id not in rules:
                    rules[rule_id] = {"id": rule_id,
                        "shortDescription": {"text": _RULE_DESCRIPTIONS.get(rule_id, rule_id)},
                        "defaultConfiguration": {"level": "warning"}}
        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": _TOOL_NAME, "version": _TOOL_VERSION,
                "informationUri": _TOOL_URI,
                "rules": list(rules.values())}},
                "results": sarif_results}]}
        os.makedirs(os.path.dirname(output_path) or '.', exist_ok=True)
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(sarif, f, indent=2, ensure_ascii=False)
        return output_path
