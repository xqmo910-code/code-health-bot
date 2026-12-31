"""Diff modülü testleri."""


def test_diff_apply_filter_none():
    """changed_files=None ise filtre uygulanmamalı."""
    from utils.diff import apply_diff_filter
    contents = {'a.py': 'code1', 'b.py': 'code2'}
    result = apply_diff_filter(contents, None, '/tmp')
    assert result == contents


def test_diff_apply_filter():
    """changed_files ile sadece değişen dosyalar kalmalı."""
    from utils.diff import apply_diff_filter
    contents = {'a.py': 'code1', 'b.py': 'code2', 'c.py': 'code3'}
    changed = {'/tmp/a.py', '/tmp/c.py'}
    result = apply_diff_filter(contents, changed, '/tmp')
    assert 'a.py' in result
    assert 'c.py' in result
    assert 'b.py' not in result
