"""Kod parser — dil algılama, yorum sözdizimi."""

import os

_LANGUAGES = {
    'python': {'.py': None},
    'javascript': {'.js': None, '.jsx': None, '.mjs': None, '.cjs': None},
    'typescript': {'.ts': None, '.tsx': None},
    'java': {'.java': None}, 'go': {'.go': None}, 'rust': {'.rs': None},
    'c': {'.c': None, '.h': None}, 'cpp': {'.cpp': None, '.cc': None, '.cxx': None, '.hpp': None},
    'csharp': {'.cs': None}, 'ruby': {'.rb': None}, 'php': {'.php': None},
    'swift': {'.swift': None}, 'kotlin': {'.kt': None, '.kts': None}, 'scala': {'.scala': None},
    'dart': {'.dart': None}, 'lua': {'.lua': None}, 'r': {'.r': None}, 'perl': {'.pl': None},
    'shell': {'.sh': None, '.bash': None}, 'powershell': {'.ps1': None},
    'sql': {'.sql': None}, 'vue': {'.vue': None}, 'svelte': {'.svelte': None},
    'html': {'.html': None}, 'css': {'.css': None},
    'scss': {'.scss': None}, 'less': {'.less': None},
}

EXTENSION_LANGUAGE_MAP = {}
for _lang, _exts in _LANGUAGES.items():
    for _ext in _exts:
        EXTENSION_LANGUAGE_MAP[_ext] = _lang

COMMENT_SYNTAX = {
    'python': ('#',), 'ruby': ('#',), 'r': ('#',), 'perl': ('#',),
    'shell': ('#',), 'powershell': ('#',), 'lua': ('--',), 'sql': ('--',),
    'html': ('<!--', '-->'), 'css': ('/*', '*/'),
    'scss': ('//', '/*', '*/'), 'less': ('//', '/*', '*/')}
_C_STYLE = ('//', '/*', '*/')
for _lang in ('javascript', 'typescript', 'java', 'go', 'rust',
              'c', 'cpp', 'csharp', 'swift', 'kotlin', 'scala'):
    COMMENT_SYNTAX.setdefault(_lang, _C_STYLE)

_SOURCE_EXTENSIONS = frozenset(EXTENSION_LANGUAGE_MAP.keys())


def detect_language(file_path: str) -> str:
    _, ext = os.path.splitext(file_path)
    return EXTENSION_LANGUAGE_MAP.get(ext.lower(), 'unknown')


def get_comment_syntax(language: str) -> tuple:
    return COMMENT_SYNTAX.get(language, ('#', '//'))


def is_source_file(file_path: str) -> bool:
    _, ext = os.path.splitext(file_path)
    return ext.lower() in _SOURCE_EXTENSIONS
