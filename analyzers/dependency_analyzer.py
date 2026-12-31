"""Bağımlılık analizi — dosya tarama, güvenlik, kullanım."""

import os
import re
import time
from typing import Any, Dict, List, Set
from analyzers import AnalysisResult, BaseAnalyzer, Issue, IssueCategory, Severity


class DependencyAnalyzer(BaseAnalyzer):
    def __init__(self):
        super().__init__()
        self.name = "Dependencies"
        self.description = "Bağımlılık yönetimi, güvenlik ve kullanım analizi"
        self.category = IssueCategory.DEPENDENCY

    VULNERABLE_PACKAGES = {
        'python': {
            'requests': ('2.32.0', 'CVE-2024-35195'),
            'flask': ('3.0.0', 'CVE-2023-30861'),
            'django': ('4.2.6', 'CVE-2023-41164'),
            'pillow': ('10.0.0', 'CVE-2023-44271'),
            'cryptography': ('41.0.0', 'CVE-2023-38325'),
            'urllib3': ('2.0.4', 'CVE-2023-43804'),
            'aiohttp': ('3.8.5', 'CVE-2023-37276'),
            'jinja2': ('3.1.2', 'CVE-2023-30861')},
        'javascript': {
            'lodash': ('4.17.21', 'CVE-2021-23337'),
            'axios': ('0.21.2', 'CVE-2021-3749'),
            'node-fetch': ('2.6.7', 'CVE-2022-0235'),
            'express': ('4.18.2', 'CVE-2022-24999'),
            'minimist': ('1.2.6', 'CVE-2021-44906'),
            'json5': ('2.2.2', 'CVE-2022-46175'),
            'semver': ('7.5.2', 'CVE-2022-25883')}}
    _FILE_HANDLERS = {
        'requirements.txt': '_analyze_requirements_txt',
        'package.json': '_analyze_package_json',
        'Pipfile': '_analyze_pipfile'}
    _SOURCE_EXTENSIONS = ('.py', '.js', '.ts', '.jsx', '.tsx')
    _SETUP_BASENAMES = ('setup.py', 'setup.cfg')

    def analyze(self, file_path: str, content: str, config: Any) -> AnalysisResult:
        start = time.time()
        result = AnalysisResult(analyzer_name=self.name)
        result.files_analyzed = 1
        basename = os.path.basename(file_path)
        if basename in self._SETUP_BASENAMES:
            self._analyze_setup_py(file_path, content, result)
        elif basename in self._FILE_HANDLERS:
            getattr(self, self._FILE_HANDLERS[basename])(file_path, content, result)
        elif file_path.endswith(self._SOURCE_EXTENSIONS):
            self._analyze_imports(file_path, content, result)
        result.execution_time = time.time() - start
        return result

    def analyze_project(self, all_files: Dict[str, str], config: Any) -> AnalysisResult:
        start = time.time()
        result = AnalysisResult(analyzer_name=f"{self.name} (Project)")
        dep_files = []
        source_files = []
        dep_names = set(self._FILE_HANDLERS.keys()) | set(self._SETUP_BASENAMES)
        for file_path in all_files:
            bn = os.path.basename(file_path)
            if bn in dep_names:
                dep_files.append(file_path)
            elif file_path.endswith(self._SOURCE_EXTENSIONS):
                source_files.append(file_path)
        result.add_metric("dependency_files", len(dep_files))
        result.add_metric("source_files", len(source_files))
        for circ in self._detect_circular_imports(all_files):
            result.add_issue(Issue(
                file_path=circ['file'], line_number=circ['line'],
                message=f"Döngüsel import tespit edildi: {circ['from']} → {circ['to']}",
                severity=Severity.HIGH, category=self.category,
                suggestion="Modül yapısını yeniden düzenleyin veya lazy import kullanın",
                rule_id="DEP004"))
        result.execution_time = time.time() - start
        return result

    def _analyze_requirements_txt(self, file_path: str, content: str, result: AnalysisResult):
        packages, unpinned, vulnerable = [], [], []
        for line in content.split('\n'):
            parsed = self._parse_requirement_line(line)
            if parsed is None:
                continue
            name, version = parsed
            packages.append(name)
            if not version or '==' not in (version or ''):
                unpinned.append(name)
            vuln_info = self.VULNERABLE_PACKAGES.get('python', {}).get(name)
            if vuln_info:
                vulnerable.append({'name': name, 'cve': vuln_info[1], 'fixed': vuln_info[0]})
        result.add_metric("packages", packages)
        result.add_metric("total_packages", len(packages))
        if unpinned:
            result.add_issue(Issue(
                file_path=file_path, line_number=1,
                message=f"{len(unpinned)} paket versiyonu sabitlenmemiş: "
                        f"{', '.join(unpinned[:5])}",
                severity=Severity.MEDIUM, category=IssueCategory.DEPENDENCY,
                suggestion="Tüm paketleri == ile sabitleyin (pip freeze)",
                rule_id="DEP001"))
        for vuln in vulnerable:
            result.add_issue(Issue(
                file_path=file_path, line_number=1,
                message=f"🔴 Güvenlik açığı: {vuln['name']} - {vuln['cve']} "
                        f"(fix: >= {vuln['fixed']})",
                severity=Severity.CRITICAL, category=IssueCategory.DEPENDENCY,
                suggestion=f"Paketi {vuln['fixed']} veya üzeri versiyona güncelleyin",
                rule_id="DEP002"))

    @staticmethod
    def _parse_requirement_line(line: str):
        line = line.strip()
        if not line or line.startswith('#') or line.startswith('-'):
            return None
        match = re.match(r'^([a-zA-Z0-9_.-]+)\s*([=<>!~]+.+)?$', line)
        if not match:
            return None
        return match.group(1).lower(), match.group(2)

    def _analyze_package_json(self, file_path: str, content: str, result: AnalysisResult):
        import json
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            result.add_issue(Issue(
                file_path=file_path, line_number=1, message="Geçersiz JSON formatı",
                severity=Severity.HIGH, category=self.category, rule_id="DEP003"))
            return
        all_deps = {}
        all_deps.update(data.get('dependencies', {}))
        all_deps.update(data.get('devDependencies', {}))
        result.add_metric("total_dependencies", len(all_deps))
        unpinned = [
            name for name, version in all_deps.items()
            if not (version.startswith('^') or version.startswith('~>'))
            and (version.startswith('*') or version == 'latest')]
        if unpinned:
            result.add_issue(Issue(
                file_path=file_path, line_number=1,
                message=f"{len(unpinned)} paket versiyonu belirsiz",
                severity=Severity.LOW, category=self.category,
                suggestion="Versiyonları cụti olarak belirtin", rule_id="DEP001"))
        for name, _version in all_deps.items():
            vuln_info = self.VULNERABLE_PACKAGES.get('javascript', {}).get(name.lower())
            if vuln_info:
                result.add_issue(Issue(
                    file_path=file_path, line_number=1,
                    message=f"🔴 Güvenlik açığı: {name} - {vuln_info[1]}",
                    severity=Severity.CRITICAL, category=self.category,
                    suggestion=f"Paketi {vuln_info[0]} veya üzeri versiyona güncelleyin",
                    rule_id="DEP002"))

    def _analyze_setup_py(self, file_path: str, content: str, result: AnalysisResult):
        match = re.search(r'install_requires\s*=\s*\[(.*?)\]', content, re.DOTALL)
        if match:
            result.add_metric("install_requires",
                              re.findall(r'["\']([^"\']+)', match.group(1)))

    def _analyze_pipfile(self, file_path: str, content: str, result: AnalysisResult):
        for line in content.split('\n'):
            line = line.strip()
            if '=' not in line or line.startswith('#'):
                continue
            match = re.match(r'(\w+)\s*=\s*["\'](.*)["\']', line)
            if match and (not match.group(2) or match.group(2) == '*'):
                result.add_issue(Issue(
                    file_path=file_path, line_number=0,
                    message=f"Paket '{match.group(1)}' versiyonsuz",
                    severity=Severity.LOW, category=self.category, rule_id="DEP001"))

    def _analyze_imports(self, file_path: str, content: str, result: AnalysisResult):
        imports = self._extract_imports(content)
        used_names = self._extract_used_names(content)
        for imp in imports:
            name = imp.split('.')[-1]
            if name not in used_names and name != '*':
                result.add_issue(Issue(
                    file_path=file_path, line_number=0,
                    message=f"Kullanılmayan import: {imp}",
                    severity=Severity.LOW, category=self.category,
                    suggestion="Kullanılmayan import'u kaldırın", rule_id="DEP005"))

    def _extract_imports(self, content: str) -> List[str]:
        # Strip comments before processing to avoid FP on # noqa:, # type: ignore lines
        clean_lines = []
        for line in content.split('\n'):
            line = re.sub(r'#.*$', '', line).strip()
            if line:
                clean_lines.append(line)
        clean_content = '\n'.join(clean_lines)
        imports = []
        for match in re.finditer(
            r'^(?:from\s+(\S+)\s+)?import\s+(.+)$', clean_content, re.MULTILINE):
            module = match.group(1) or match.group(2)
            for imp in re.split(r'[,\s]+', module):
                imp = imp.strip()
                if imp:
                    imports.append(imp)
        for pat in (r'import\s+.*?from\s+["\']([^"\']+)["\']',
                    r'require\s*\(\s*["\']([^"\']+)["\']'):
            for match in re.finditer(pat, clean_content):
                imports.append(match.group(1))
        return imports

    def _extract_used_names(self, content: str) -> Set[str]:
        # Only extract names from non-comment lines
        names = set()
        for line in content.split('\n'):
            if line.strip().startswith('#'):
                continue
            # Strip inline comments
            line = re.sub(r'#.*$', '', line)
            for m in re.finditer(r'\b([a-zA-Z_]\w*)\b', line):
                names.add(m.group(1))
        return names

    def _detect_circular_imports(self, all_files: Dict[str, str]) -> list:
        py_files = {f: c for f, c in all_files.items() if f.endswith('.py')}
        import_graph = {}
        for file_path, content in py_files.items():
            imports = set()
            for match in re.finditer(
                r'^(?:from\s+(\S+)\s+)?import\s+', content, re.MULTILINE):
                if match.group(1):
                    imports.add(match.group(1))
            import_graph[file_path] = imports
        visited = set()
        rec_stack = set()
        circular = []
        state = {'visited': visited, 'rec_stack': rec_stack,
                 'circular': circular, 'depth': 0}
        for f in py_files:
            if f not in visited:
                self._dfs(f, py_files, import_graph, state)
        return circular

    def _dfs(self, node: str, py_files: Dict[str, str],
             graph: Dict[str, set], state: dict) -> None:
        if state['depth'] > 50:
            return
        state['visited'].add(node)
        state['rec_stack'].add(node)
        for neighbor in graph.get(node, set()):
            neighbor_file = None
            for f in py_files:
                norm_f = f.replace('\\', '/')
                if neighbor.replace('.', '/') in norm_f or neighbor in f:
                    neighbor_file = f
                    break
            if neighbor_file is None:
                continue
            if neighbor_file not in state['visited']:
                state['depth'] += 1
                self._dfs(neighbor_file, py_files, graph, state)
                state['depth'] -= 1
            elif neighbor_file in state['rec_stack']:
                state['circular'].append({
                    'file': node, 'from': os.path.basename(node),
                    'to': neighbor, 'line': 1})
        state['rec_stack'].discard(node)
