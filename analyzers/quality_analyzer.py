"""Kod kalitesi analizi — fonksiyon uzunluğu, complexity, stil."""

import ast
import os
import re
import time
from typing import Any
from analyzers import AnalysisResult, BaseAnalyzer, Issue, IssueCategory, Severity


class QualityAnalyzer(BaseAnalyzer):
    def __init__(self):
        super().__init__()
        self.name = "Quality"
        self.description = "Kod kalitesi, kompleksite ve bakım kolaylığı analizi"
        self.category = IssueCategory.QUALITY

    _DEP_MANIFEST_NAMES = frozenset({
        'requirements.txt', 'package.json', 'pipfile',
        'pyproject.toml', 'cargo.toml', 'go.mod', 'gemfile', 'composer.json',
    })

    def analyze(self, file_path: str, content: str, config: Any) -> AnalysisResult:
        start = time.time()
        result = AnalysisResult(analyzer_name=self.name)
        lines = content.split('\n')
        result.files_analyzed = 1
        basename = os.path.basename(file_path).lower()
        if basename in self._DEP_MANIFEST_NAMES or (basename.startswith('requirements') and basename.endswith('.txt')):
            result.execution_time = time.time() - start
            return result
        result.add_metric("total_lines", len(lines))
        result.add_metric("non_empty_lines", sum(1 for l in lines if l.strip()))
        result.add_metric("comment_lines", sum(1 for l in lines if self._is_comment(l)))
        result.files_analyzed = 1
        max_lines = getattr(config, 'max_file_lines', 500)
        if len(lines) > max_lines:
            result.add_issue(Issue(
                file_path=file_path, line_number=1,
                message=f"Dosya çok uzun: {len(lines)} satır (maks: {max_lines})",
                severity=Severity.MEDIUM, category=self.category,
                suggestion="Dosyayı daha küçük modüllere ayırın", rule_id="Q001"))
        limits = {
            'complexity': getattr(config, 'max_complexity', 10),
            'params': getattr(config, 'max_parameters', 5),
            'func_lines': getattr(config, 'max_function_lines', 50),
            'nesting': getattr(config, 'max_nesting_depth', 8)}
        functions = self._extract_functions(content, file_path)
        for func in functions:
            self._check_function(file_path, lines, result, func, limits)
        result.add_metric("total_functions", len(functions))
        self._check_code_style(file_path, lines, result)
        self._calculate_metrics(file_path, lines, result)
        result.execution_time = time.time() - start
        return result

    def _check_function(self, file_path, lines, result, func, limits):
        name = func.get('name', 'unknown')
        start = func.get('start_line', 0)
        end = func.get('end_line', len(lines))
        fi = (file_path, name, start)
        fls = lines[start - 1:end]
        sls = lines[start:end]
        fl = end - start
        if fl > limits['func_lines']:
            result.add_issue(Issue(
                file_path=fi[0], line_number=fi[2],
                message=f"Fonksiyon '{fi[1]}' çok uzun: {fl} satır (maks: {limits['func_lines']})",
                severity=Severity.MEDIUM, category=IssueCategory.QUALITY,
                suggestion="Fonksiyonu daha küçük parçalara ayırın", rule_id="Q002"))
        pc = len(func.get('params', []))
        if pc > limits['params']:
            result.add_issue(Issue(
                file_path=fi[0], line_number=fi[2],
                message=f"Fonksiyon '{fi[1]}' çok fazla parametre: {pc} (maks: {limits['params']})",
                severity=Severity.LOW, category=IssueCategory.QUALITY,
                suggestion="Parametreleri bir dataclass veya dict'e taşıyın", rule_id="Q003"))
        # Strip comments before complexity calculation to avoid FP on comment keywords
        is_hash_comment = file_path.lower().endswith(('.py', '.rb', '.sh', '.bash', '.pl', '.r'))
        comment_re = r'#.*$' if is_hash_comment else r'(?://.*$|#.*$)'
        clean_fls = [re.sub(comment_re, '', l) for l in fls]
        cx = self._calculate_complexity('\n'.join(clean_fls))
        if cx > limits['complexity']:
            result.add_issue(Issue(
                file_path=file_path, line_number=start,
                message=f"Fonksiyon '{name}' çok karmaşık: complexity={cx} (maks: {limits['complexity']})",
                severity=Severity.HIGH, category=IssueCategory.QUALITY,
                suggestion="Fonksiyonu basitleştirin veya bölün", rule_id="Q004",
                code_snippet=f"def {name}(...)  # complexity: {cx}"))
        dp = self._calculate_nesting(fls)
        if dp > limits['nesting']:
            result.add_issue(Issue(
                file_path=file_path, line_number=start,
                message=f"Fonksiyon '{name}' çok derin: derinlik={dp} (maks: {limits['nesting']})",
                severity=Severity.MEDIUM, category=IssueCategory.QUALITY,
                suggestion="İç içe yapıyı azaltın (early return, guard clause)",
                rule_id="Q005"))
        body = [l.strip() for l in sls if l.strip() and not l.strip().startswith('#')]
        if func.get('is_abstract'):
            # Abstract methods are expected to be empty — skip Q006
            return
        if len(body) == 0 or (len(body) == 1 and body[0] == 'pass'):
            result.add_issue(Issue(
                file_path=fi[0], line_number=fi[2],
                message=f"Fonksiyon '{fi[1]}' boş veya sadece 'pass' içeriyor",
                severity=Severity.LOW, category=IssueCategory.QUALITY,
                suggestion="TODO yorumu ekleyin veya fonksiyonu kaldırın", rule_id="Q006"))

    @staticmethod
    def _calculate_complexity(code: str) -> int:
        keywords = [r'\bif\b', r'\belif\b', r'\belse\b', r'\bfor\b', r'\bwhile\b',
                    r'\band\b', r'\bor\b', r'&&', r'\|\|', r'\bexcept\b', r'\bcatch\b',
                    r'\bcase\b', r'\?\.', r'\?\s*[^:]+:', r'\breturn\b.*\bor\b']
        return 1 + sum(len(re.findall(kw, code)) for kw in keywords)

    def _calculate_nesting(self, lines: list) -> int:
        if not lines:
            return 0
        base_indent = 0
        for line in lines:
            if not self._is_empty(line):
                base_indent = self._count_indent(line)
                break
        max_depth = 0
        for line in lines:
            if self._is_empty(line) or self._is_comment(line):
                continue
            indent = self._count_indent(line)
            depth = max(0, indent - base_indent) // 4
            max_depth = max(max_depth, depth)
        return max_depth

    def _extract_functions(self, content: str, file_path: str) -> list:
        if file_path.endswith('.py'):
            try:
                return self._extract_functions_ast(content)
            except SyntaxError:
                pass
        return self._extract_functions_regex(content.split('\n'))

    def _extract_functions_ast(self, content: str) -> list:
        tree = ast.parse(content)
        functions = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                params = [arg.arg for arg in node.args.args if arg.arg not in ('self', 'cls')]
                is_abstract = any(
                    isinstance(d, ast.Name) and d.id == 'abstractmethod'
                    for d in node.decorator_list)
                functions.append({
                    'name': node.name, 'start_line': node.lineno,
                    'end_line': getattr(node, 'end_lineno', node.lineno + 10),
                    'params': params, 'is_abstract': is_abstract})
        return functions

    def _extract_functions_regex(self, lines: list) -> list:
        functions = []
        current_func = None
        for i, line in enumerate(lines):
            stripped = line.strip()
            if not stripped:
                continue
            func_name = self._get_function_name(stripped)
            if func_name:
                if current_func:
                    current_func['end_line'] = i
                    functions.append(current_func)
                # Collect multi-line signature params
                params = self._extract_param_names_multi(lines, i)
                current_func = {
                    'name': func_name, 'start_line': i + 1,
                    'end_line': len(lines),
                    'params': params}
        if current_func:
            # Find next sibling at same indent level to fix "function too long" FP
            indentation = len(lines[current_func['start_line'] - 1]) - len(
                lines[current_func['start_line'] - 1].lstrip())
            for j in range(current_func['start_line'], len(lines)):
                s = lines[j].strip()
                if not s:
                    continue
                cur_indent = len(lines[j]) - len(lines[j].lstrip())
                # A new def/class at same or lower indent ends this function
                if cur_indent <= indentation and (
                        s.startswith('def ') or s.startswith('class ') or
                        s.startswith('async def ')):
                    current_func['end_line'] = j + 1
                    break
            functions.append(current_func)
        return functions

    @staticmethod
    def _extract_param_names_multi(lines: list, start_line: int) -> list:
        """Multi-line function signature parameter extraction."""
        # Collect all lines until we find the closing ')'
        combined = ''
        for i in range(start_line, min(start_line + 10, len(lines))):
            combined += lines[i].strip()
            if ')' in combined:
                break
        return QualityAnalyzer._extract_param_names(combined)

    @staticmethod
    def _extract_param_names(line: str) -> list:
        match = re.search(r'\(([^)]*)\)', line)
        if not match:
            return []
        params = []
        for param in match.group(1).split(','):
            param = param.strip()
            if param and param not in ('self', 'cls'):
                name = param.split('=')[0].split(':')[0].strip()
                if name and not name.startswith('*'):
                    params.append(name)
        return params

    def _check_code_style(self, file_path: str, lines: list, result: AnalysisResult):
        norm_path = file_path.replace('\\', '/')
        is_report = '/reports/' in norm_path or norm_path.endswith('.html')
        for i, line in enumerate(lines, 1):
            if line != line.rstrip() and line.strip():
                result.add_issue(Issue(
                    file_path=file_path, line_number=i,
                    message="Satır sonunda gereksiz whitespace var",
                    severity=Severity.INFO, category=IssueCategory.STYLE, rule_id="S001"))
            # Skip long-line check for report template files (HTML strings)
            if not is_report and len(line) > 120:
                result.add_issue(Issue(
                    file_path=file_path, line_number=i,
                    message=f"Satır çok uzun: {len(line)} karakter (maks: 120)",
                    severity=Severity.INFO, category=IssueCategory.STYLE, rule_id="S002"))
            if '\t' in line and ' ' in line[:len(line) - len(line.lstrip())]:
                # Only flag if indent itself has mixed tab+space
                indent = line[:len(line) - len(line.lstrip())]
                if '\t' in indent and ' ' in indent:
                    result.add_issue(Issue(
                        file_path=file_path, line_number=i,
                        message="Tab ve space karışımı kullanımı",
                        severity=Severity.LOW, category=IssueCategory.STYLE, rule_id="S003"))

    @staticmethod
    def _calculate_metrics(file_path: str, lines: list, result: AnalysisResult):
        blank_lines = sum(1 for l in lines if not l.strip())
        code_lines = sum(1 for l in lines if l.strip() and not l.strip().startswith('#'))
        comment_lines = sum(1 for l in lines if l.strip() and l.strip().startswith('#'))
        result.add_metric("blank_lines", blank_lines)
        result.add_metric("code_lines", code_lines)
        result.add_metric("comment_lines", comment_lines)
        result.add_metric("comment_ratio",
                          round(comment_lines / max(code_lines, 1) * 100, 1))
