"""Performans analizi — N+1, verimsiz pattern, döngü içi IO."""

import re
import time
from dataclasses import dataclass
from typing import Any
from analyzers import AnalysisResult, BaseAnalyzer, Issue, IssueCategory, Severity


@dataclass(frozen=True)
class LoopCheck:
    rule_id: str
    pattern: str
    message: str
    suggestion: str
    severity: Severity = Severity.HIGH


@dataclass(frozen=True)
class LineCheck:
    rule_id: str
    pattern: str
    message: str
    suggestion: str
    severity: Severity = Severity.MEDIUM
    skip_comment: bool = False
    check_string: bool = False


class PerformanceAnalyzer(BaseAnalyzer):
    _DB_CHECK = LoopCheck(
        rule_id="PERF002",
        pattern=(r'\.query\s*\(|\.filter\s*\(|\.execute\s*\('
                 r'|\.find_one\s*\(|\.find_many\s*\(|\.select\s*\('
                 r'|\.raw\s*\(|cursor\.\w+\s*\('
                 r'|\.fetchone\s*\(|\.fetchall\s*\(|SELECT\s+.*FROM'),
        message="🔴 Döngü içinde veritabanı sorgusu (N+1 riski)",
        suggestion="Toplu sorgulama (bulk query) veya prefetch kullanın")
    _STRING_CONCAT_CHECK = LoopCheck(
        rule_id="PERF001", pattern=r'(\+=|\+\s*=\s*)["\']',
        message="Döngü içinde string concatenation (+ operatörü)",
        suggestion="''.join() veya f-string kullanın", severity=Severity.MEDIUM)
    _REGEX_COMPILE_CHECK = LoopCheck(
        rule_id="PERF009", pattern=r're\.compile\s*\(',
        message="Döngü içinde regex compile - her iterasyonda yeniden derlenir",
        suggestion="re.compile()'ı döngü dışına taşıyın", severity=Severity.MEDIUM)
    _GLOBAL_MUTABLE_CHECK = LineCheck(
        rule_id="PERF003",
        pattern=r'global\s+\w+.*(?:=\s*\[\]|=\s*\{\}|=\s*set\(\))',
        message="Global mutable state kullanımı",
        suggestion="Thread-safe yapılar veya encapsulation kullanın")
    _IMPORT_STAR_CHECK = LineCheck(
        rule_id="PERF004", pattern=r'from\s+\w+\s+import\s+\*',
        message="Wildcard import kullanımı (from X import *)",
        suggestion="Sadece gerekli isimleri import edin",
        skip_comment=True, check_string=True)

    def __init__(self):
        super().__init__()
        self.name = "Performance"
        self.description = "Performans sorunları, N+1 sorgular, bellek sızıntıları"
        self.category = IssueCategory.PERFORMANCE

    _DEP_MANIFEST_NAMES = frozenset({
        'requirements.txt', 'package.json', 'pipfile',
        'pyproject.toml', 'cargo.toml', 'go.mod', 'gemfile', 'composer.json',
    })

    def analyze(self, file_path: str, content: str, config: Any) -> AnalysisResult:
        import os
        start = time.time()
        result = AnalysisResult(analyzer_name=self.name)
        result.files_analyzed = 1
        basename = os.path.basename(file_path).lower()
        if basename in self._DEP_MANIFEST_NAMES or (basename.startswith('requirements') and basename.endswith('.txt')):
            result.execution_time = time.time() - start
            return result
        lines = content.split('\n')
        is_python = file_path.lower().endswith('.py')
        self._apply_checks(file_path, lines, result,
                           [self._STRING_CONCAT_CHECK, self._DB_CHECK],
                           line_filter=lambda l, i, s: self._is_in_loop(l, i),
                           flags=re.IGNORECASE)
        if is_python:
            self._apply_checks(file_path, lines, result,
                               [self._GLOBAL_MUTABLE_CHECK, self._IMPORT_STAR_CHECK])
            self._check_inefficient_patterns(file_path, lines, result)
            self._check_large_iterations(file_path, lines, result)
        self._apply_checks(file_path, lines, result,
                           [self._REGEX_COMPILE_CHECK],
                           line_filter=lambda l, i, s: self._is_in_loop(l, i),
                           flags=re.IGNORECASE)
        result.execution_time = time.time() - start
        return result

    _INEFFICIENT_PATTERNS = [
        LoopCheck(rule_id="PERF005", pattern=r'(\w+)\s*=\s*\[\]\s*\n\s*for\s+',
                  message="List comprehension daha verimli olabilir",
                  suggestion="List comprehension kullanmayı düşünün", severity=Severity.LOW),
        LoopCheck(rule_id="PERF006", pattern=r'if\s+\w+\s+in\s+\[',
                  message="List'de 'in' kontrolü O(n) - set kullanın",
                  suggestion="Büyük listelerde 'set' veya 'dict' kullanın", severity=Severity.LOW),
        LoopCheck(rule_id="PERF007", pattern=r'for\s+\w+\s+in\s+range\s*\(\s*len\s*\(',
                  message="range(len()) kullanımı - enumerate tercih edilmeli",
                  suggestion="enumerate() kullanın", severity=Severity.LOW)]

    def _apply_checks(self, file_path, lines, result, checks, *,
                      line_filter=None, flags=0):
        for check in checks:
            for i, line in enumerate(lines, 1):
                stripped = line.strip()
                if getattr(check, 'skip_comment', False) and stripped.startswith('#'):
                    continue
                if line_filter and not line_filter(lines, i - 1, stripped):
                    continue
                match = re.search(check.pattern, line, flags)
                if not match:
                    continue
                if getattr(check, 'check_string', False) and self._is_in_string_literal(line, match.start()):
                    continue
                result.add_issue(Issue(
                    file_path=file_path, line_number=i, message=check.message,
                    severity=check.severity, category=self.category,
                    code_snippet=stripped[:100], suggestion=check.suggestion,
                    rule_id=check.rule_id))

    def _check_inefficient_patterns(self, file_path, lines, result):
        seen_perf005 = set()
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if self._is_pattern_line(stripped):
                continue
            for check in self._INEFFICIENT_PATTERNS:
                if check.rule_id == 'PERF005':
                    # Multi-line match: line starts 'x = []' and next non-comment
                    # non-empty line starts with 'for', AND the for-body contains .append
                    if re.match(r'(\w+)\s*=\s*\[\]\s*$', stripped):
                        for j in range(i, len(lines)):
                            nxt = lines[j].strip()
                            if not nxt or nxt.startswith('#'):
                                continue
                            if re.match(r'for\s+', nxt):
                                # Check if for-loop body contains .append on the list var
                                # Look ahead for an append call within the loop body
                                list_var = re.match(r'(\w+)', stripped).group(1)
                                has_append = any(
                                    f'{list_var}.append' in lines[k]
                                    for k in range(j + 1, min(j + 10, len(lines)))
                                )
                                if has_append:
                                    key = (file_path, i)
                                    if key not in seen_perf005:
                                        seen_perf005.add(key)
                                        result.add_issue(Issue(
                                            file_path=file_path, line_number=i,
                                            message=check.message,
                                            severity=check.severity,
                                            category=self.category,
                                            code_snippet=stripped[:100],
                                            suggestion=check.suggestion,
                                            rule_id=check.rule_id))
                            break
                elif re.search(check.pattern, line):
                    result.add_issue(Issue(
                        file_path=file_path, line_number=i, message=check.message,
                        severity=check.severity, category=self.category,
                        code_snippet=stripped[:100], suggestion=check.suggestion,
                        rule_id=check.rule_id))

    def _check_large_iterations(self, file_path, lines, result):
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if re.search(r'list\s*\(\s*\[', stripped):
                result.add_issue(Issue(
                    file_path=file_path, line_number=i,
                    message="Gereksiz list() wrapping",
                    severity=Severity.LOW, category=self.category,
                    code_snippet=stripped[:100],
                    suggestion="List comprehension'ı doğrudan kullanın",
                    rule_id="PERF008"))

    def _is_in_loop(self, lines, current_idx):
        current_indent = self._count_indent(lines[current_idx])
        for j in range(current_idx - 1, -1, -1):
            prev_line = lines[j].strip()
            if not prev_line:
                continue
            prev_indent = self._count_indent(lines[j])
            if re.match(r'(for|while)\s+', prev_line) and prev_indent < current_indent:
                return True
            if prev_indent <= current_indent and not re.match(r'(for|while)\s+', prev_line):
                break
        return False

    @staticmethod
    def _is_in_string_literal(line, pos):
        before = line[:pos]
        return ((before.count("'") - before.count("\\'")) % 2 == 1 or
                (before.count('"') - before.count('\\"')) % 2 == 1)
