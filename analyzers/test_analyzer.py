"""Test kapsamı analizi — test dosyası varlığı, kalitesi, oranı."""

import ast
import os
import re
import time
from typing import Any, List
from analyzers import AnalysisResult, BaseAnalyzer, Issue, IssueCategory, Severity


class TestAnalyzer(BaseAnalyzer):
    def __init__(self):
        super().__init__()
        self.name = "Test Coverage"
        self.description = "Test kapsamı, test kalitesi ve test oranı analizi"
        self.category = IssueCategory.TEST

    def analyze(self, file_path: str, content: str, config: Any) -> AnalysisResult:
        start = time.time()
        result = AnalysisResult(analyzer_name=self.name)
        lines = content.split('\n')
        result.files_analyzed = 1
        if self._is_test_file(file_path):
            self._analyze_test_file(file_path, content, lines, result)
        else:
            self._analyze_source_file(file_path, content, lines, result)
        result.execution_time = time.time() - start
        return result

    def analyze_project(self, source_files: List[str],
                        test_files: List[str], config: Any) -> AnalysisResult:
        start = time.time()
        result = AnalysisResult(analyzer_name=f"{self.name} (Project)")
        source_count = len(source_files)
        test_count = len(test_files)
        result.add_metric("source_files", source_count)
        result.add_metric("test_files", test_count)
        result.add_metric("test_ratio", round(test_count / max(source_count, 1), 2))
        result.files_analyzed = source_count + test_count
        untested = [s for s in source_files
                    if not self._has_corresponding_test(s, test_files)]
        if untested:
            ratio = 1 - len(untested) / max(source_count, 1)
            severity = (Severity.HIGH if ratio < 0.3
                        else Severity.MEDIUM if ratio < 0.6 else Severity.LOW)
            names = ', '.join(untested[:5])
            suffix = '...' if len(untested) > 5 else ''
            result.add_issue(Issue(
                file_path=untested[0], line_number=1,
                message=f"Test kapsamı düşük: %{ratio * 100:.0f} "
                        f"({len(untested)} dosyada test yok)",
                severity=severity, category=self.category,
                suggestion=f"Testlenmeyen dosyalar: {names}{suffix}",
                rule_id="TEST001"))
        total_funcs = total_assertions = 0
        for tf in test_files:
            try:
                with open(tf, encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                total_funcs += len(re.findall(r'(def\s+test_\w+|it\s*\(|test\s*\()', content))
                total_assertions += len(re.findall(
                    r'(assert|expect|should|\.toEqual|\.toBe|\.assert)',
                    content, re.IGNORECASE))
            except OSError:
                pass
        result.add_metric("total_test_functions", total_funcs)
        result.add_metric("total_assertions", total_assertions)
        result.add_metric("assertions_per_test",
                          round(total_assertions / max(total_funcs, 1), 1))
        if total_funcs > 0:
            avg = total_assertions / total_funcs
            if avg < 1.5:
                result.add_issue(Issue(
                    file_path=test_files[0] if test_files else "tests/", line_number=1,
                    message=f"Düşük assertion oranı: ortalama {avg:.1f} assertion/test",
                    severity=Severity.MEDIUM, category=self.category,
                    suggestion="Her test fonksiyonunda en az 2-3 assertion olmalı",
                    rule_id="TEST002"))
        result.execution_time = time.time() - start
        return result

    def _is_test_file(self, file_path):
        basename = os.path.basename(file_path)
        return any(re.search(p, basename) for p in [
            r'^test_', r'_test\.py$', r'\.test\.js$', r'\.test\.ts$',
            r'\.spec\.js$', r'\.spec\.ts$', r'Test\.java$',
            r'Tests\.java$', r'_test\.go$', r'_test\.rb$'])

    def _has_corresponding_test(self, source_file, test_files):
        basename = os.path.basename(source_file)
        name, ext = os.path.splitext(basename)
        possible = [f"test_{name}{ext}", f"{name}_test{ext}", f"test_{name}.py"]
        for tf in test_files:
            tf_basename = os.path.basename(tf)
            norm_tf = tf.replace('\\', '/')
            if tf_basename in possible:
                return True
            if f"tests/test_{name}" in norm_tf or f"test/test_{name}" in norm_tf:
                return True
            if name in tf_basename and 'test' in tf_basename.lower():
                return True
        return False

    def _analyze_test_file(self, file_path, content, lines, result):
        test_funcs = re.findall(r'def\s+(test_\w+)', content)
        result.add_metric("test_functions", len(test_funcs))
        result.add_metric("function_names", test_funcs)
        assertions = len(re.findall(r'(assert|self\.assert|expect|should)', content, re.IGNORECASE))
        result.add_metric("assertions", assertions)
        mocks = len(re.findall(r'(mock|patch|Mock|MagicMock|jest\.mock|sinon)', content))
        result.add_metric("mocks", mocks)
        if test_funcs and assertions == 0:
            result.add_issue(Issue(
                file_path=file_path, line_number=1,
                message="Test dosyasında assertion bulunamadı",
                severity=Severity.MEDIUM, category=self.category,
                suggestion="Testler assertion içermeli", rule_id="TEST003"))
        for func_name in test_funcs:
            match = re.search(rf'def\s+{func_name}\s*\(', content)
            if not match:
                continue
            start_line = content[:match.start()].count('\n') + 1
            remaining = content[match.end():]
            next_func = re.search(r'\ndef\s+', remaining)
            func_end = (remaining[:next_func.start()].count('\n') + 1
                        if next_func else len(lines))
            func_len = func_end - start_line + 1
            if func_len > 50:
                result.add_issue(Issue(
                    file_path=file_path, line_number=start_line,
                    message=f"Test fonksiyonu '{func_name}' çok uzun ({func_len} satır)",
                    severity=Severity.LOW, category=self.category,
                    suggestion="Uzun testleri yardımcı fonksiyonlara bölün",
                    rule_id="TEST004"))

    def _analyze_source_file(self, file_path, content, lines, result):
        public_funcs = []
        try:
            tree = ast.parse(content)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if not node.name.startswith('_'):
                        public_funcs.append({'name': node.name, 'line': node.lineno})
        except (SyntaxError, ValueError):
            for match in re.finditer(r'def\s+(\w+)\s*\(', content):
                name = match.group(1)
                if not name.startswith('_'):
                    public_funcs.append({'name': name,
                                         'line': content[:match.start()].count('\n') + 1})
        result.add_metric("public_functions", len(public_funcs))
