"""Bağımlılık analizi — dosya tarama, sürüm karşılaştırmalı CVE kontrolü, kullanım."""

import fnmatch
import os
import re
import time
from typing import Any, Dict, List, Optional, Set, Tuple
from analyzers import AnalysisResult, BaseAnalyzer, Issue, IssueCategory, Severity
from utils.file_scanner import FileScanner


def _parse_version_tuple(raw: str) -> Optional[Tuple[int, ...]]:
    """Sürüm dizesini karşılaştırılabilir sayısal tuple'a çevir (ör. '3.1.0' -> (3, 1, 0))."""
    if not raw:
        return None
    cleaned = raw.strip().lstrip('vV').strip('"\' ')
    match = re.match(r'^(\d+(?:\.\d+)*)', cleaned)
    if not match:
        return None
    parts = [int(p) for p in match.group(1).split('.')]
    return tuple(parts) if parts else None


def _cmp_tuples(a: Tuple[int, ...], b: Tuple[int, ...]) -> int:
    """İki sürüm tuple'ını sıfırla eşitleyerek karşılaştır: -1 (<), 0 (==), 1 (>)."""
    n = max(len(a), len(b))
    pa = a + (0,) * (n - len(a))
    pb = b + (0,) * (n - len(b))
    return (pa > pb) - (pa < pb)


def _is_version_vulnerable(version_spec: Optional[str], fixed_version: str) -> bool:
    """Belirtilen sürüm kısıtının bilinen güvenlik açığı içerip içermediğini sürüm bazlı kontrol et.

    Örnekler:
      flask==1.0      vs fixed 3.0.0 -> True  (zafiyetli)
      flask==3.1.0    vs fixed 3.0.0 -> False (güvenli)
      flask>=3.0.0    vs fixed 3.0.0 -> False (güvenli)
      flask>=1.0,<2.0 vs fixed 3.0.0 -> True  (zafiyetli)
      lodash "4.17.21" vs fixed 4.17.21 -> False (güvenli)
    """
    if not version_spec:
        return False
    spec = version_spec.strip().strip('"\' ')
    if not spec or spec in ('*', 'latest'):
        return False
    fixed_tuple = _parse_version_tuple(fixed_version)
    if fixed_tuple is None:
        return False

    # PEP 440 / npm aralık kısıtlarını ayır (ör. '>=1.0,<2.0' veya '>= 1.0, < 2.0')
    clauses = [c.strip() for c in spec.split(',') if c.strip()]
    if not clauses:
        return False

    upper_bound_exclusive: Optional[Tuple[int, ...]] = None
    upper_bound_inclusive: Optional[Tuple[int, ...]] = None
    lower_bound: Optional[Tuple[int, ...]] = None
    lower_inclusive = True
    exact_version: Optional[Tuple[int, ...]] = None

    for clause in clauses:
        if clause.startswith('==='):
            v = _parse_version_tuple(clause[3:])
            if v is not None:
                exact_version = v
        elif clause.startswith('=='):
            v = _parse_version_tuple(clause[2:])
            if v is not None:
                exact_version = v
        elif clause.startswith('<='):
            v = _parse_version_tuple(clause[2:])
            if v is not None:
                upper_bound_inclusive = v
        elif clause.startswith('<') and not clause.startswith('<>'):
            v = _parse_version_tuple(clause[1:])
            if v is not None:
                upper_bound_exclusive = v
        elif clause.startswith('>='):
            v = _parse_version_tuple(clause[2:])
            if v is not None:
                lower_bound = v
                lower_inclusive = True
        elif clause.startswith('>'):
            v = _parse_version_tuple(clause[1:])
            if v is not None:
                lower_bound = v
                lower_inclusive = False
        elif clause.startswith('^') or clause.startswith('~') or clause.startswith('~='):
            v = _parse_version_tuple(clause.lstrip('^~= '))
            if v is not None:
                lower_bound = v
                lower_inclusive = True
        else:
            # Çıplak sürüm: '4.17.20', '1.0.0', '1.0.*'
            v = _parse_version_tuple(clause)
            if v is not None:
                if clause.endswith('.*'):
                    lower_bound = v
                    lower_inclusive = True
                else:
                    exact_version = v

    if exact_version is not None:
        return _cmp_tuples(exact_version, fixed_tuple) < 0
    if upper_bound_exclusive is not None:
        return _cmp_tuples(upper_bound_exclusive, fixed_tuple) <= 0
    if upper_bound_inclusive is not None:
        return _cmp_tuples(upper_bound_inclusive, fixed_tuple) < 0
    if lower_bound is not None:
        cmp_val = _cmp_tuples(lower_bound, fixed_tuple)
        return cmp_val < 0 if lower_inclusive else cmp_val <= 0
    return False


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
            'jinja2': ('3.1.2', 'CVE-2023-30861'),
            'werkzeug': ('3.0.3', 'CVE-2024-34069'),
            'pyyaml': ('5.4', 'CVE-2020-14343')},
        'javascript': {
            'lodash': ('4.17.21', 'CVE-2021-23337'),
            'axios': ('0.21.2', 'CVE-2021-3749'),
            'node-fetch': ('2.6.7', 'CVE-2022-0235'),
            'express': ('4.18.2', 'CVE-2022-24999'),
            'minimist': ('1.2.6', 'CVE-2021-44906'),
            'json5': ('2.2.2', 'CVE-2022-46175'),
            'semver': ('7.5.2', 'CVE-2022-25883'),
            'tar': ('6.2.1', 'CVE-2024-28863')}}
    _FILE_HANDLERS = {
        'requirements.txt': '_analyze_requirements_txt',
        'package.json': '_analyze_package_json',
        'Pipfile': '_analyze_pipfile',
        'pyproject.toml': '_analyze_pyproject_toml'}
    _SOURCE_EXTENSIONS = (
        '.py', '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx',
        '.java', '.go', '.rs', '.rb', '.php', '.cs',
        '.c', '.cpp', '.cc', '.cxx', '.h', '.hpp',
        '.swift', '.kt', '.kts', '.scala', '.sh', '.bash',
    )
    _SETUP_BASENAMES = ('setup.py', 'setup.cfg')

    def _is_requirement_filename(self, basename: str) -> bool:
        return basename == 'requirements.txt' or (
            basename.startswith('requirements') and basename.endswith('.txt')
        )

    def analyze(self, file_path: str, content: str, config: Any) -> AnalysisResult:
        start = time.time()
        result = AnalysisResult(analyzer_name=self.name)
        result.files_analyzed = 1
        basename = os.path.basename(file_path)
        if basename in self._SETUP_BASENAMES:
            self._analyze_setup_py(file_path, content, result)
        elif self._is_requirement_filename(basename):
            self._analyze_requirements_txt(file_path, content, result)
        elif basename in self._FILE_HANDLERS:
            getattr(self, self._FILE_HANDLERS[basename])(file_path, content, result)
        elif file_path.lower().endswith(self._SOURCE_EXTENSIONS):
            self._analyze_imports(file_path, content, result)
        result.execution_time = time.time() - start
        return result

    def _discover_missing_dependency_files(
        self, all_files: Dict[str, str], config: Any, target_dir: Optional[str]
    ) -> Dict[str, str]:
        """Varsayılan uzantı filtresinde olmayan requirements.txt / package.json vb. dosyaları otomatik topla."""
        root = target_dir or getattr(config, 'target_directory', None)
        if not root or not os.path.isdir(root):
            return {}
        dep_cfg = getattr(config, 'dependency', None)
        patterns = list(getattr(dep_cfg, 'dependency_files', None) or [
            'requirements.txt', 'requirements*.txt', 'package.json',
            'setup.py', 'setup.cfg', 'Pipfile', 'pyproject.toml',
            'Cargo.toml', 'go.mod', 'Gemfile', 'composer.json',
        ])
        scanner = FileScanner(config)
        discovered_paths = scanner.scan_dependency_files(root, patterns)
        existing_real = {os.path.realpath(p) for p in all_files}
        extra: Dict[str, str] = {}
        for fp in discovered_paths:
            if os.path.realpath(fp) in existing_real:
                continue
            content = scanner.read_file(fp)
            if content is not None:
                extra[fp] = content
        return extra

    def analyze_project(
        self, all_files: Dict[str, str], config: Any, target_dir: Optional[str] = None
    ) -> AnalysisResult:
        start = time.time()
        result = AnalysisResult(analyzer_name=f"{self.name} (Project)")
        dep_files = []
        source_files = []
        dep_names = set(self._FILE_HANDLERS.keys()) | set(self._SETUP_BASENAMES)

        for file_path in all_files:
            bn = os.path.basename(file_path)
            if bn in dep_names or self._is_requirement_filename(bn):
                dep_files.append(file_path)
            elif file_path.lower().endswith(self._SOURCE_EXTENSIONS):
                source_files.append(file_path)

        # Varsayılan uzantı filtresi .txt/.json içermese bile bağımlılık dosyalarını otomatik analiz et
        extra_dep_files = self._discover_missing_dependency_files(all_files, config, target_dir)
        analyzed_dep_count = len(dep_files) + len(extra_dep_files)
        result.add_metric("dependency_files", analyzed_dep_count)
        result.add_metric("source_files", len(source_files))

        for dep_path, dep_content in extra_dep_files.items():
            dep_res = self.analyze(dep_path, dep_content, config)
            result.issues.extend(dep_res.issues)
            for key, val in dep_res.metrics.items():
                if key in ('total_packages', 'total_dependencies'):
                    result.metrics[key] = result.metrics.get(key, 0) + val
                elif key not in result.metrics:
                    result.metrics[key] = val

        for circ in self._detect_circular_imports(all_files):
            result.add_issue(Issue(
                file_path=circ['file'], line_number=circ['line'],
                message=f"Döngüsel import tespit edildi: {circ['from']} → {circ['to']}",
                severity=Severity.HIGH, category=self.category,
                suggestion="Modül yapısını yeniden düzenleyin veya lazy import kullanın",
                rule_id="DEP004"))
        result.files_analyzed = analyzed_dep_count
        result.execution_time = time.time() - start
        return result

    def _analyze_requirements_txt(self, file_path: str, content: str, result: AnalysisResult):
        packages, unpinned, vulnerable = [], [], []
        unpinned_lines: List[int] = []
        for line_no, line in enumerate(content.split('\n'), 1):
            parsed = self._parse_requirement_line(line)
            if parsed is None:
                continue
            name, version = parsed
            packages.append(name)
            if not version or '==' not in version:
                unpinned.append(name)
                unpinned_lines.append(line_no)
            vuln_info = self.VULNERABLE_PACKAGES.get('python', {}).get(name)
            if vuln_info and _is_version_vulnerable(version, vuln_info[0]):
                vulnerable.append({
                    'name': name, 'version': version or 'unconstrained',
                    'cve': vuln_info[1], 'fixed': vuln_info[0], 'line': line_no,
                })
        result.add_metric("packages", packages)
        result.add_metric("total_packages", len(packages))
        if unpinned:
            result.add_issue(Issue(
                file_path=file_path, line_number=unpinned_lines[0],
                message=f"{len(unpinned)} paket versiyonu sabitlenmemiş: "
                        f"{', '.join(unpinned[:5])}",
                severity=Severity.MEDIUM, category=IssueCategory.DEPENDENCY,
                suggestion="Tüm paketleri == ile sabitleyin (pip freeze)",
                rule_id="DEP001"))
        for vuln in vulnerable:
            result.add_issue(Issue(
                file_path=file_path, line_number=vuln['line'],
                message=f"🔴 Güvenlik açığı: {vuln['name']} ({vuln['version']}) - {vuln['cve']} "
                        f"(fix: >= {vuln['fixed']})",
                severity=Severity.CRITICAL, category=IssueCategory.DEPENDENCY,
                suggestion=f"Paketi {vuln['fixed']} veya üzeri versiyona güncelleyin",
                rule_id="DEP002"))

    @staticmethod
    def _parse_requirement_line(line: str):
        # Satır içi yorumları ve ortam işaretçilerini temizle
        line = re.sub(r'#.*$', '', line).split(';', 1)[0].strip()
        if not line or line.startswith('-'):
            return None
        match = re.match(r'^([a-zA-Z0-9_.-]+)(?:\[[^\]]+\])?\s*([=<>!~]+.+)?$', line)
        if not match:
            return None
        name = match.group(1).lower().replace('_', '-')
        spec = match.group(2).strip() if match.group(2) else None
        return name, spec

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
            if not (version.startswith('^') or version.startswith('~'))
            and (version.startswith('*') or version == 'latest')
        ]
        if unpinned:
            result.add_issue(Issue(
                file_path=file_path, line_number=1,
                message=f"{len(unpinned)} paket versiyonu belirsiz",
                severity=Severity.LOW, category=self.category,
                suggestion="Versiyonları net olarak belirtin", rule_id="DEP001"))
        for name, version in all_deps.items():
            vuln_info = self.VULNERABLE_PACKAGES.get('javascript', {}).get(name.lower())
            if vuln_info and _is_version_vulnerable(str(version), vuln_info[0]):
                result.add_issue(Issue(
                    file_path=file_path, line_number=1,
                    message=f"🔴 Güvenlik açığı: {name} ({version}) - {vuln_info[1]} "
                            f"(fix: >= {vuln_info[0]})",
                    severity=Severity.CRITICAL, category=self.category,
                    suggestion=f"Paketi {vuln_info[0]} veya üzeri versiyona güncelleyin",
                    rule_id="DEP002"))

    def _analyze_pyproject_toml(self, file_path: str, content: str, result: AnalysisResult):
        # [project] dependencies = ["flask==1.0", ...]
        match = re.search(r'dependencies\s*=\s*\[(.*?)\]', content, re.DOTALL)
        if not match:
            return
        packages, unpinned, unpinned_lines, vulnerable = [], [], [], []
        base_line = content[:match.start()].count('\n') + 1
        for offset, raw_item in enumerate(re.findall(r'["\']([^"\']+)["\']', match.group(1))):
            parsed = self._parse_requirement_line(raw_item)
            if parsed is None:
                continue
            name, version = parsed
            packages.append(name)
            line_no = base_line + offset
            if not version or '==' not in version:
                unpinned.append(name)
                unpinned_lines.append(line_no)
            vuln_info = self.VULNERABLE_PACKAGES.get('python', {}).get(name)
            if vuln_info and _is_version_vulnerable(version, vuln_info[0]):
                vulnerable.append({
                    'name': name, 'version': version or 'unconstrained',
                    'cve': vuln_info[1], 'fixed': vuln_info[0], 'line': line_no,
                })
        result.add_metric("packages", packages)
        result.add_metric("total_packages", len(packages))
        if unpinned:
            result.add_issue(Issue(
                file_path=file_path, line_number=unpinned_lines[0],
                message=f"{len(unpinned)} paket versiyonu sabitlenmemiş: {', '.join(unpinned[:5])}",
                severity=Severity.MEDIUM, category=IssueCategory.DEPENDENCY,
                suggestion="Bağımlılıkları == ile sabitleyin", rule_id="DEP001"))
        for vuln in vulnerable:
            result.add_issue(Issue(
                file_path=file_path, line_number=vuln['line'],
                message=f"🔴 Güvenlik açığı: {vuln['name']} ({vuln['version']}) - {vuln['cve']} "
                        f"(fix: >= {vuln['fixed']})",
                severity=Severity.CRITICAL, category=IssueCategory.DEPENDENCY,
                suggestion=f"Paketi {vuln['fixed']} veya üzeri versiyona güncelleyin",
                rule_id="DEP002"))

    def _analyze_setup_py(self, file_path: str, content: str, result: AnalysisResult):
        match = re.search(r'install_requires\s*=\s*\[(.*?)\]', content, re.DOTALL)
        if match:
            result.add_metric("install_requires",
                              re.findall(r'["\']([^"\']+)', match.group(1)))

    def _analyze_pipfile(self, file_path: str, content: str, result: AnalysisResult):
        in_packages = False
        for i, line in enumerate(content.split('\n'), 1):
            stripped = line.strip()
            if stripped.startswith('[') and stripped.endswith(']'):
                in_packages = stripped.lower() in ('[packages]', '[dev-packages]')
                continue
            if not in_packages or '=' not in stripped or stripped.startswith('#'):
                continue
            match = re.match(r'([a-zA-Z0-9_.-]+)\s*=\s*["\']([^"\']*)["\']', stripped)
            if match:
                pkg_name = match.group(1).lower().replace('_', '-')
                pkg_ver = match.group(2).strip()
                if not pkg_ver or pkg_ver == '*':
                    result.add_issue(Issue(
                        file_path=file_path, line_number=i,
                        message=f"Paket '{pkg_name}' versiyonsuz",
                        severity=Severity.LOW, category=self.category, rule_id="DEP001"))
                vuln_info = self.VULNERABLE_PACKAGES.get('python', {}).get(pkg_name)
                if vuln_info and _is_version_vulnerable(pkg_ver, vuln_info[0]):
                    result.add_issue(Issue(
                        file_path=file_path, line_number=i,
                        message=f"🔴 Güvenlik açığı: {pkg_name} ({pkg_ver}) - {vuln_info[1]} "
                                f"(fix: >= {vuln_info[0]})",
                        severity=Severity.CRITICAL, category=self.category,
                        suggestion=f"Paketi {vuln_info[0]} veya üzeri versiyona güncelleyin",
                        rule_id="DEP002"))

    def _analyze_imports(self, file_path: str, content: str, result: AnalysisResult):
        imports = self._extract_imports_with_lines(content)
        used_names = self._extract_used_names(content)
        for line_no, imp in imports:
            name = imp.split('.')[-1]
            if name not in used_names and name != '*':
                result.add_issue(Issue(
                    file_path=file_path, line_number=line_no,
                    message=f"Kullanılmayan import: {imp}",
                    severity=Severity.LOW, category=self.category,
                    suggestion="Kullanılmayan import'u kaldırın", rule_id="DEP005"))

    def _extract_imports_with_lines(self, content: str) -> List[Tuple[int, str]]:
        imports: List[Tuple[int, str]] = []
        for line_no, raw_line in enumerate(content.split('\n'), 1):
            line = re.sub(r'#.*$', '', raw_line).strip()
            if not line:
                continue
            m = re.match(r'^(?:from\s+(\S+)\s+)?import\s+(.+)$', line)
            if m:
                module = m.group(1) or m.group(2)
                for imp in re.split(r'[,\s]+', module):
                    imp = imp.strip()
                    if imp:
                        imports.append((line_no, imp))
            for pat in (r'import\s+.*?from\s+["\']([^"\']+)["\']',
                        r'require\s*\(\s*["\']([^"\']+)["\']'):
                for jm in re.finditer(pat, line):
                    imports.append((line_no, jm.group(1)))
        return imports

    def _extract_imports(self, content: str) -> List[str]:
        return [imp for _, imp in self._extract_imports_with_lines(content)]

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
