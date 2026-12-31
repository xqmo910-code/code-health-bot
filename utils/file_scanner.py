"""Dosya tarayıcı — dizin tarama, filtreleme, okuma."""

import fnmatch
import os
from pathlib import Path
from typing import Dict, List, Optional

_SENSITIVE_DIRS = frozenset({
    '.git', '.svn', '.hg', '.env', '.env.local', '.env.production',
    '.env.staging', '.ssh', '.gnupg', '.aws', '.azure', '.gcloud',
    'credentials', 'secrets'})
_SENSITIVE_FILES = frozenset({
    '.env', '.env.local', '.env.production', '.env.staging',
    'id_rsa', 'id_ed25519', 'id_ecdsa', '.htpasswd', '.netrc'})
DEFAULT_MAX_FILE_SIZE = 25 * 1024 * 1024


class FileScanner:
    def __init__(self, config=None):
        self.config = config
        self.extensions = getattr(config, 'extensions', []) if config else []
        self.exclude_dirs = getattr(config, 'exclude_dirs', []) if config else []
        self.exclude_files = getattr(config, 'exclude_files', []) if config else []
        self.max_file_size = getattr(config, 'max_file_size', DEFAULT_MAX_FILE_SIZE)

    def scan(self, root_dir: str) -> List[str]:
        root = Path(root_dir).resolve()
        if not root.exists():
            raise FileNotFoundError(f"Dizin bulunamadı: {root_dir}")
        if not root.is_dir():
            raise NotADirectoryError(f"Dizin değil: {root_dir}")
        found_files = []
        visited_real_paths = set()
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            real_dir = os.path.realpath(dirpath)
            if real_dir in visited_real_paths:
                dirnames.clear()
                continue
            visited_real_paths.add(real_dir)
            dirnames[:] = [d for d in dirnames if not self._is_excluded_dir(d)]
            for filename in filenames:
                full_path = self._try_add_file(dirpath, filename)
                if full_path:
                    found_files.append(full_path)
        return sorted(found_files)

    def _try_add_file(self, dirpath, filename):
        if self._is_excluded_file(filename):
            return None
        if filename in _SENSITIVE_FILES:
            return None
        if self.extensions and not self._matches_extension(filename):
            return None
        full_path = os.path.join(dirpath, filename)
        try:
            if os.path.getsize(full_path) > self.max_file_size:
                return None
        except OSError:
            return None
        return full_path

    def read_file(self, file_path: str) -> Optional[str]:
        try:
            if os.path.getsize(file_path) > self.max_file_size:
                return None
        except OSError:
            return None
        try:
            with open(file_path, encoding='utf-8') as f:
                return f.read()
        except UnicodeDecodeError:
            try:
                with open(file_path, encoding='latin-1') as f:
                    content = f.read()
                    if content.count('\x00') > len(content) * 0.01:
                        return None
                    return content
            except (OSError, UnicodeDecodeError):
                return None
        except OSError:
            return None

    def read_all(self, file_paths: List[str]) -> Dict[str, str]:
        contents = {}
        for path in file_paths:
            content = self.read_file(path)
            if content is not None:
                contents[path] = content
        return contents

    def _is_excluded_dir(self, dirname):
        if dirname in _SENSITIVE_DIRS:
            return True
        for pattern in self.exclude_dirs:
            if fnmatch.fnmatch(dirname, pattern) or dirname == pattern:
                return True
        return False

    def _is_excluded_file(self, filename):
        return any(fnmatch.fnmatch(filename, p) for p in self.exclude_files)

    def _matches_extension(self, filename):
        _, ext = os.path.splitext(filename)
        return ext.lower() in [e.lower() if e.startswith('.') else f'.{e.lower()}'
                               for e in self.extensions]

    def scan_dependency_files(self, root_dir: str, patterns: Optional[List[str]] = None) -> List[str]:
        """Uzantı filtresinden bağımsız olarak bağımlılık manifest dosyalarını bul."""
        if patterns is None:
            dep_cfg = getattr(self.config, 'dependency', None) if self.config else None
            patterns = list(getattr(dep_cfg, 'dependency_files', None) or [
                'requirements.txt', 'requirements*.txt', 'package.json',
                'setup.py', 'setup.cfg', 'Pipfile', 'pyproject.toml',
                'Cargo.toml', 'go.mod', 'Gemfile', 'composer.json',
            ])
        root = Path(root_dir).resolve()
        if not root.exists() or not root.is_dir():
            return []
        found_files: List[str] = []
        visited_real_paths = set()
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            real_dir = os.path.realpath(dirpath)
            if real_dir in visited_real_paths:
                dirnames.clear()
                continue
            visited_real_paths.add(real_dir)
            dirnames[:] = [d for d in dirnames if not self._is_excluded_dir(d)]
            for filename in filenames:
                if filename in _SENSITIVE_FILES or self._is_excluded_file(filename):
                    continue
                if not any(fnmatch.fnmatch(filename, p) for p in patterns):
                    continue
                full_path = os.path.join(dirpath, filename)
                try:
                    if os.path.getsize(full_path) > self.max_file_size:
                        continue
                except OSError:
                    continue
                found_files.append(full_path)
        return sorted(found_files)

    def get_file_stats(self, root_dir: str) -> Dict:
        files = self.scan(root_dir)
        stats = {'total_files': len(files), 'by_extension': {}, 'total_size': 0}
        for f in files:
            ext = os.path.splitext(f)[1] or 'no_extension'
            stats['by_extension'][ext] = stats['by_extension'].get(ext, 0) + 1
            try:
                stats['total_size'] += os.path.getsize(f)
            except OSError:
                pass
        return stats
