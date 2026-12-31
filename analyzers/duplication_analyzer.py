"""Kod duplikasyonu analizi — Rabin-Karp tabanlı near-duplicate tespiti."""

import re
import time
from collections import defaultdict
from typing import Any, Dict
from analyzers import AnalysisResult, BaseAnalyzer, Issue, IssueCategory, Severity
from analyzers._cross_file import (
    calc_body_start as _body_start,
    compute_line_hashes as _compute_line_hashes,
    find_cross_file_duplicates as _cross_find,
    find_similar_functions as _cross_similar)


class DuplicationAnalyzer(BaseAnalyzer):
    def __init__(self):
        super().__init__()
        self.name = "Duplication"
        self.description = "Kod duplikasyonu ve copy-paste tespiti"
        self.category = IssueCategory.DUPLICATION

    def analyze(self, file_path: str, content: str, config: Any) -> AnalysisResult:
        start = time.time()
        result = AnalysisResult(analyzer_name=self.name)
        result.files_analyzed = 1
        lines = content.split('\n')
        dup_config = getattr(config, 'duplication', config)
        window_size = getattr(dup_config, 'window_size', 4)
        min_block = getattr(dup_config, 'min_block_size', 6)
        threshold = getattr(dup_config, 'similarity_threshold', 0.85)
        duplicates = self._find_internal_duplicates(file_path, lines, window_size, min_block)
        for dup in duplicates:
            result.add_issue(self._dup_issue(file_path, dup))
        for pair in _cross_similar(content, file_path, threshold):
            result.add_issue(self._similar_issue(file_path, pair))
        if lines:
            dup_line_set = set()
            for d in duplicates:
                dup_line_set.update(range(d['line_start'], d['line_end'] + 1))
            ratio = min(len(dup_line_set), len(lines)) / len(lines) * 100
            result.add_metric("duplication_ratio", round(ratio, 1))
        else:
            result.add_metric("duplication_ratio", 0.0)
        result.add_metric("internal_duplicates", len(duplicates))
        result.execution_time = time.time() - start
        return result

    def analyze_project(self, all_files: Dict[str, str], config: Any) -> AnalysisResult:
        return _cross_find(all_files, config)

    @staticmethod
    def _dup_issue(file_path, dup):
        sev = Severity.MEDIUM if dup['block_size'] < 10 else Severity.HIGH
        return Issue(
            file_path=file_path, line_number=dup['line_start'],
            message=(f"Kod duplikasyonu tespit edildi ({dup['block_size']} satır, "
                     f"{dup['original_line']}. satırla benzer)"),
            severity=sev, category=IssueCategory.DUPLICATION,
            code_snippet=(f"Satır {dup['line_start']}-{dup['line_end']} "
                     f"≈ Satır {dup['original_line']}-"
                     f"{dup['original_line'] + dup['block_size'] - 1}"),
            suggestion="Tekrarlayan kodu bir fonksiyon veya yardımcı sınıfa çıkarın",
            rule_id="DUP001")

    @staticmethod
    def _similar_issue(file_path, pair):
        return Issue(
            file_path=file_path, line_number=pair['line1'],
            message=(f"Benzer fonksiyonlar: '{pair['name1']}' ve '{pair['name2']}' "
                     f"(benzerlik: %{pair['similarity'] * 100:.0f})"),
            severity=Severity.MEDIUM, category=IssueCategory.DUPLICATION,
            code_snippet=f"def {pair['name1']}() ≈ def {pair['name2']}()",
            suggestion="Fonksiyonları birleştirin veya ortak yardımcı fonksiyon çıkarın",
            rule_id="DUP002")

    def _find_internal_duplicates(self, file_path, lines, window_size, min_block):
        normalized = []
        for line in lines:
            n = re.sub(r'#.*$', '', line)
            n = re.sub(r'//.*$', '', n)
            n = re.sub(r'(["\']).*?\1', 'STR', n)
            normalized.append(re.sub(r'\s+', ' ', n).strip())
        hashes = _compute_line_hashes(normalized, window_size)
        hash_map = defaultdict(list)
        for line_no, h in hashes:
            hash_map[h].append(line_no)
        duplicates = []
        seen_ranges = set()
        for start_lines in hash_map.values():
            if len(start_lines) < 2:
                continue
            for idx, s1 in enumerate(start_lines):
                for s2 in start_lines[idx + 1:]:
                    if abs(s1 - s2) < window_size:
                        continue
                    block_size = self._extend_match(normalized, s1 - 1, s2 - 1)
                    if block_size < min_block:
                        continue
                    range_key = (min(s1, s2), max(s1, s2))
                    if range_key in seen_ranges:
                        continue
                    lo, hi = min(s1 - 1, s2 - 1), max(s1 - 1, s2 - 1)
                    if (self._is_data_boilerplate(normalized, lo, block_size)
                            or self._is_data_boilerplate(normalized, hi, block_size)):
                        continue
                    seen_ranges.add(range_key)
                    original = min(s1, s2)
                    duplicate = max(s1, s2)
                    duplicates.append({
                        'line_start': duplicate,
                        'line_end': duplicate + block_size - 1,
                        'original_line': original,
                        'block_size': block_size})
        return self._merge_overlapping(duplicates)

    @staticmethod
    def _is_data_boilerplate(normalized, start, block_size):
        block = normalized[start:start + block_size]
        if len(block) < 3:
            return False
        data_patterns = (
            re.compile(r"^\s*\w+\s*:\s*\{\s*\w+\s*:"),
            re.compile(r"^\s*\(r?(?:STR|['\"])"),
            re.compile(r"^\s*(?:Issue|LoopCheck|LineCheck)\("),
            re.compile(r"^\s*Severity\.\w+"),
            re.compile(r"^\s*\w+=\w[\w.]*\s*,\s*$"),
            re.compile(r"^\s*\)\)\s*,?\s*$"),
            # Dict/list literal data lines: key-value pairs, list items
            re.compile(r"^\s*(?:['\"]\w+.*['\"]|['\"])\s*:\s*['\"\[\(]"),
            re.compile(r"^\s*(?:['\"]\w+.*['\"]|['\"])\s*:\s*\d+[,\}]?\s*$"),
            re.compile(r"^\s*(?:['\"]\w+.*['\"]|['\"])\s*:\s*[\[\{]"),
            re.compile(r"^\s*['\"][^'\"]+['\"]\s*:\s*['\"][^'\"]+['\"],?\s*$"),
            # Dict literal continuation lines
            re.compile(r"^\s*['\"][^'\"]+['\"]\s*,\s*$"),
            re.compile(r"^\s*\d+\s*,\s*$"),
            # Nested dict/list data
            re.compile(r"^\s*\{['\"]\w+.*['\"]\s*:\s*\d+"),
            re.compile(r"^\s*\}\s*,?\s*$"),
            re.compile(r"^\s*\]\s*,?\s*$"),
            # After normalization: all strings become STR — catch data structures
            re.compile(r"^\s*STR\s*:\s*\{\s*STR\s*:"),
            re.compile(r"^\s*STR\s*:\s*\("),
            re.compile(r"^\s*STR\s*:\s*STR\s*,?\s*$"),
        )
        matches = sum(1 for line in block if any(p.search(line) for p in data_patterns))
        return matches >= len(block) * 0.40

    @staticmethod
    def _merge_overlapping(duplicates):
        if not duplicates:
            return []
        sorted_dups = sorted(duplicates, key=lambda d: (d['line_start'], -d['block_size']))
        merged = [dict(sorted_dups[0])]
        for dup in sorted_dups[1:]:
            current = merged[-1]
            if dup['line_start'] > current['line_end'] + 1:
                merged.append(dict(dup))
                continue
            if dup['block_size'] <= current['block_size']:
                continue
            current['line_start'] = min(current['line_start'], dup['line_start'])
            current['line_end'] = max(current['line_end'], dup['line_end'])
            current['original_line'] = dup['original_line']
            current['block_size'] = current['line_end'] - current['line_start'] + 1
        return merged

    @staticmethod
    def _extend_match(normalized, s1, s2):
        size = 0
        len_n = len(normalized)
        while s1 + size < len_n and s2 + size < len_n:
            if normalized[s1 + size] != normalized[s2 + size]:
                break
            size += 1
        return size
