"""SAST ignore desteği — inline `# sast-ignore:` yorumları ve `.sastignore` dosyası."""

import fnmatch
import os
import re
from typing import Dict, List, Optional, Set


_INLINE_IGNORE_RE = re.compile(
    r'#\s*sast-ignore\s*:?\s*([\w,\- ]*)')


def parse_inline_ignores(file_path: str, content: str) -> Dict[int, Set[str]]:
    """Bir dosyadaki # sast-ignore: RULE_ID satırlarını parse et.

    Döndürür: {line_number: {RULE_ID, ...}}
    Boş rule ID (sadece # sast-ignore) = tüm kuralları ignore et.
    """
    ignores: Dict[int, Set[str]] = {}
    for i, line in enumerate(content.split('\n'), 1):
        match = _INLINE_IGNORE_RE.search(line)
        if not match:
            continue
        rule_ids = match.group(1).strip()
        if rule_ids:
            ignores[i] = {r.strip().upper() for r in re.split(r'[\s,]+', rule_ids) if r.strip()}
        else:
            # Boş = wildcard — tüm kuralları ignore et
            ignores[i] = {'*'}
    return ignores


class SastIgnore:
    """.sastignore dosyası parser — .gitignore benzeri syntax."""

    def __init__(self, root_dir: str):
        self._patterns: List[str] = []
        self._file_glob: List[str] = []
        self._rule_ignore: Dict[str, Set[str]] = {}  # glob -> {rule_ids}
        self._load(os.path.join(root_dir, '.sastignore'))

    def _load(self, path: str):
        if not os.path.isfile(path):
            return
        with open(path, encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                # Format: [GLOB_PATTERN] [RULE_ID ...]
                parts = line.split()
                if len(parts) >= 2 and not parts[0].startswith('*'):
                    # "path.py SEC001 SEC002" format
                    self._rule_ignore.setdefault(parts[0], set()).update(
                        r.upper() for r in parts[1:])
                else:
                    self._patterns.append(line)
                    if any(c in line for c in '*?[]'):
                        self._file_glob.append(line)

    def is_ignored(self, file_path: str) -> bool:
        """Bir dosya tamamen ignore edilmeli mi?"""
        for pattern in self._patterns:
            if '/' in pattern:
                if fnmatch.fnmatch(file_path, pattern):
                    return True
            else:
                if fnmatch.fnmatch(os.path.basename(file_path), pattern):
                    return True
        return False

    def ignored_rules(self, file_path: str) -> Set[str]:
        """Bir dosya için ignore edilen rule ID'leri."""
        result: Set[str] = set()
        for pattern, rules in self._rule_ignore.items():
            if fnmatch.fnmatch(file_path, pattern) or \
                    fnmatch.fnmatch(os.path.basename(file_path), pattern):
                result.update(rules)
        return result

    def to_inline_map(self, file_path: str, content: str) -> Dict[int, Set[str]]:
        """Inline + sastignore birleşik ignore map."""
        result = parse_inline_ignores(file_path, content)
        file_rules = self.ignored_rules(file_path)
        if file_rules:
            # Add file-level rules to every line
            for ln in range(1, len(content.split('\n')) + 1):
                existing = result.setdefault(ln, set())
                existing.update(file_rules)
        return result


def should_skip_issue(
    file_path: str,
    line_number: int,
    rule_id: str,
    inline_ignores: Dict[int, Set[str]],
    sast_ignore: Optional[SastIgnore] = None,
) -> bool:
    """Bir issue'nun sast-ignore veya .sastignore tarafından bastırılıp
    bastırılmadığını kontrol et."""
    # Inline check
    for ln in (line_number, line_number - 1, line_number + 1):
        rules = inline_ignores.get(ln, set())
        if '*' in rules or rule_id.upper() in rules:
            return True

    # .sastignore file-level check
    if sast_ignore:
        if rule_id.upper() in sast_ignore.ignored_rules(file_path):
            return True

    return False
