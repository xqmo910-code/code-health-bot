"""Çapraz dosya ve benzer fonksiyon duplikasyon analizi. DuplicationAnalyzer tarafından kullanılır."""

import ast
import os
import re
from collections import defaultdict
from typing import Any, Dict, List, Tuple
from analyzers import AnalysisResult, Issue, IssueCategory, Severity


def compute_line_hashes(lines: list, window_size: int) -> List[Tuple[int, int]]:
    hashes = []
    limit = len(lines) - window_size + 1
    for i in range(limit):
        hashes.append((i + 1, hash('\n'.join(lines[i:i + window_size]))))
    return hashes


def compute_similarity(lines1: list, start1: int,
                       lines2: list, start2: int, window: int) -> float:
    match_count = total = 0
    len1, len2 = len(lines1), len(lines2)
    for i in range(window):
        idx1, idx2 = start1 + i, start2 + i
        if idx1 < len1 and idx2 < len2:
            total += 1
            if lines1[idx1].strip() == lines2[idx2].strip():
                match_count += 1
    return match_count / max(total, 1)


def calc_body_start(node) -> int:
    """Docstring'leri atlar — gövde asıl kod satırından başlar."""
    fallback = node.lineno + 1
    if not node.body:
        return fallback
    first_stmt = node.body[0]
    if not isinstance(first_stmt, ast.Expr):
        return first_stmt.lineno
    if not isinstance(first_stmt.value, (ast.Constant, ast.Str)):
        return first_stmt.lineno
    end_lineno = getattr(first_stmt, 'end_lineno', None)
    return end_lineno + 1 if end_lineno else first_stmt.lineno + 1


def find_cross_file_duplicates(all_files: Dict[str, str], config: Any) -> AnalysisResult:
    import time
    start = time.time()
    result = AnalysisResult(analyzer_name="Duplication (Project)")
    win_source = getattr(config, 'duplication', config)
    window_size = getattr(win_source, 'window_size', 4)
    thr_source = getattr(config, 'duplication', config)
    threshold = getattr(thr_source, 'similarity_threshold', 0.85)
    all_blocks = _collect_cross_file_hashes(all_files, window_size)
    cross_duplicates = _find_cross_file_duplicates(all_files, all_blocks, window_size, threshold)
    cross_duplicates = _filter_same_package_duplicates(cross_duplicates)
    _report_cross_duplicates(result, cross_duplicates)
    result.add_metric("cross_file_duplicates", len(cross_duplicates))
    result.files_analyzed = len(all_files)
    result.execution_time = time.time() - start
    return result


_INIT_PATTERN = re.compile(
    r'super\(\)\.__init__|self\.\w+\s*=\s*["\']|self\.category\s*=')
_ANALYZE_PATTERN = re.compile(
    r'def analyze\(|AnalysisResult\(|result\.files_analyzed\s*=\s*1|'
    r'result\.execution_time\s*=')


def _collect_cross_file_hashes(all_files: Dict[str, str], window_size: int) -> Dict:
    all_blocks: Dict[int, List[Tuple[str, int]]] = defaultdict(list)
    for file_path, content in all_files.items():
        lines = content.split('\n')
        for line_no, h in compute_line_hashes(lines, window_size):
            block = '\n'.join(lines[line_no - 1:line_no - 1 + window_size])
            if _is_init_boilerplate(block):
                continue
            all_blocks[h].append((file_path, line_no))
    return all_blocks


def _count_import_lines(lines: list) -> int:
    return sum(1 for l in lines if re.match(r'\s*(?:from|import)\s+', l))


def _is_import_block(lines: list) -> bool:
    return _count_import_lines(lines) >= len(lines) * 0.5


def _is_docstring_block(lines: list) -> bool:
    noise = sum(
        1 for l in lines
        if re.match(r'\s*(?:\"\"\"|\'\'\')\s*$', l.strip())
        or re.match(r'\s*(?:from|import)\s+', l)
        or l.strip() == '')
    return noise >= len(lines) * 0.6


def _is_init_boilerplate(block: str) -> bool:
    lines = block.strip().splitlines()
    if len(lines) < 3:
        return False
    if _is_import_block(lines) or _is_docstring_block(lines):
        return True
    init_matches = sum(1 for l in lines if _INIT_PATTERN.search(l))
    analyze_matches = sum(1 for l in lines if _ANALYZE_PATTERN.search(l))
    return max(init_matches, analyze_matches) >= len(lines) * 0.5


def _find_cross_file_duplicates(all_files: Dict[str, str], all_blocks: Dict,
                                window_size: int, threshold: float) -> list:
    cross_duplicates = []
    seen = set()
    for _h, locations in all_blocks.items():
        if len(locations) < 2:
            continue
        if len({loc[0] for loc in locations}) < 2:
            continue
        for idx, (f1, l1) in enumerate(locations):
            for f2, l2 in locations[idx + 1:]:
                if f1 >= f2:
                    continue
                key = (f1, l1, f2, l2)
                if key in seen:
                    continue
                seen.add(key)
                content1 = all_files.get(f1, '').split('\n')
                content2 = all_files.get(f2, '').split('\n')
                sim = compute_similarity(content1, l1 - 1, content2, l2 - 1, window_size)
                if sim >= threshold:
                    cross_duplicates.append({
                        'file1': f1, 'file2': f2,
                        'line1': l1, 'line2': l2, 'similarity': sim})
    return cross_duplicates


def _filter_same_package_duplicates(duplicates: list) -> list:
    """Plugin/mimari benzerliği (örn: analizörlerin __init__/analyze() iskeleti) filtrele."""
    result = []
    for dup in duplicates:
        dir1 = os.path.dirname(dup['file1'])
        dir2 = os.path.dirname(dup['file2'])
        if dir1 and dir2 and dir1 == dir2:
            continue
        result.append(dup)
    return result


def _report_cross_duplicates(result: AnalysisResult, cross_duplicates: list):
    for dup in cross_duplicates[:20]:
        result.add_issue(Issue(
            file_path=dup['file1'], line_number=dup['line1'],
            message=f"Çapraz dosya duplikasyonu: "
                    f"{dup['file1']}:{dup['line1']} ≈ "
                    f"{dup['file2']}:{dup['line2']}",
            severity=Severity.HIGH, category=IssueCategory.DUPLICATION,
            suggestion="Tekrarlayan kodu ortak bir modüle çıkarın",
            rule_id="DUP003"))


def find_similar_functions(content: str, file_path: str,
                           threshold: float = 0.85) -> list:
    functions = _extract_functions(content, file_path)
    return _compare_function_pairs(functions, threshold)


def _extract_functions(content: str, file_path: str) -> list:
    if file_path.endswith('.py'):
        return _extract_functions_ast(content)
    return _extract_functions_regex(content)


def _extract_functions_ast(content: str) -> list:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return _extract_functions_regex(content)
    all_lines = content.split('\n')
    functions = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        body_start = calc_body_start(node)
        body_end = getattr(node, 'end_lineno', len(all_lines))
        body = []
        for i in range(body_start - 1, min(body_end, len(all_lines))):
            line = all_lines[i].strip()
            if line and not line.startswith('#'):
                body.append(line)
        if len(body) >= 2:
            functions.append({'name': node.name, 'line': node.lineno, 'body_lines': body})
    return functions


def _extract_functions_regex(content: str) -> list:
    lines = content.split('\n')
    functions = []
    pending = None
    func_pattern = re.compile(
        r'(?:def|function|func)\s+(\w+)\s*\([^)]*\)'
        r'\s*(?:->\s*\w+\s*)?[:{]')
    comment_prefixes = ('#', '//', '/*')
    for i, line in enumerate(lines):
        stripped = line.strip()
        if not stripped:
            continue
        func_match = func_pattern.match(stripped)
        if not func_match:
            continue
        if pending is not None:
            pending['end_line'] = i
            pending['body_lines'] = [
                lines[j].strip() for j in range(pending['start_line'], i)
                if lines[j].strip() and not lines[j].strip().startswith(comment_prefixes)]
            if len(pending['body_lines']) >= 2:
                functions.append(pending)
        pending = {'name': func_match.group(1), 'line': i + 1, 'start_line': i + 1}
    if pending is not None:
        pending['end_line'] = len(lines)
        pending['body_lines'] = [
            lines[j].strip() for j in range(pending['start_line'], len(lines))
            if lines[j].strip() and not lines[j].strip().startswith(comment_prefixes)]
        if len(pending['body_lines']) >= 2:
            functions.append(pending)
    return functions


_DUnderSKIP = frozenset({
    '__init__', '__str__', '__repr__', '__eq__',
    '__hash__', '__len__', '__iter__', '__enter__', '__exit__'})
_TRIVIAL_PATTERNS = (re.compile(r'^\s*(?:return\s+)?self\.\w+(?:\s*\[\s*[\w\'"]+\s*\])?\s*$'),)
_STRUCTURE_KEYWORDS = frozenset({
    'if', 'else', 'elif', 'for', 'while', 'try', 'except',
    'return', 'yield', 'with', 'as', 'def', 'class', 'raise',
    'import', 'from', 'not', 'and', 'or', 'in', 'is'})


def _compare_function_pairs(functions: list, threshold: float = 0.85) -> list:
    similar = []
    seen = set()
    for i, f1 in enumerate(functions):
        for f2 in functions[i + 1:]:
            if (f1['name'] == f2['name'] or f1['name'] in _DUnderSKIP
                    or f2['name'] in _DUnderSKIP):
                continue
            key = (f1['name'], f2['name'])
            if key in seen:
                continue
            seen.add(key)
            if len(f1['body_lines']) < 4 or len(f2['body_lines']) < 4:
                continue
            if (_is_trivial_function(f1['body_lines'])
                    or _is_trivial_function(f2['body_lines'])):
                continue
            if not _have_similar_structure(f1['body_lines'], f2['body_lines']):
                continue
            similarity = _jaccard_similarity(
                set(f1['body_lines']), set(f2['body_lines']))
            if similarity >= threshold:
                similar.append({
                    'name1': f1['name'], 'name2': f2['name'],
                    'line1': f1['line'], 'line2': f2['line'],
                    'similarity': similarity})
    return similar


def _is_trivial_function(body_lines: list) -> bool:
    meaningful = [l for l in body_lines if l and not l.startswith('#') and l != 'pass']
    if len(meaningful) <= 1:
        return True
    return all(any(pat.match(l) for pat in _TRIVIAL_PATTERNS) for l in meaningful)


def _have_similar_structure(body1: list, body2: list) -> bool:
    kw1 = _extract_structure_keywords(body1)
    kw2 = _extract_structure_keywords(body2)
    if not kw1 and not kw2:
        ratio = min(len(body1), len(body2)) / max(len(body1), len(body2))
        return ratio > 0.7
    union = kw1 | kw2
    if not union:
        return True
    return len(kw1 & kw2) / len(union) >= 0.3


def _extract_structure_keywords(body_lines: list) -> set:
    found = set()
    for line in body_lines:
        for token in re.split(r'[\s(),:;=+\-*/<>!&|^~\[\]{}]', line):
            if token in _STRUCTURE_KEYWORDS:
                found.add(token)
    return found


def _jaccard_similarity(set1: set, set2: set) -> float:
    if not set1 or not set2:
        return 0.0
    return len(set1 & set2) / len(set1 | set2)
