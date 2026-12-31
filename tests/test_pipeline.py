"""Pipeline testleri — tam çalıştırma, CI fail-on, paralel (Linux & Windows uyumlu)."""

import json
import os
import shutil
import subprocess
import sys
import tempfile


def test_full_run():
    out_dir = tempfile.mkdtemp(prefix='test-health-')
    try:
        result = subprocess.run(
            [sys.executable, 'main.py', '.', '--format', 'json',
             '--output', out_dir, '-q'],
            capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60,
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        )
        assert result.returncode == 0, \
            f"Exit code: {result.returncode}\nstderr: {result.stderr}"
        report_path = os.path.join(out_dir, 'health-report.json')
        assert os.path.exists(report_path)

        with open(report_path, encoding='utf-8') as f:
            data = json.load(f)
        assert 'overall' in data
        assert 'analyzers' in data
        assert data['overall']['score'] > 0
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


def test_full_run_analyzers():
    out_dir = tempfile.mkdtemp(prefix='test-health2-')
    try:
        result = subprocess.run(
            [sys.executable, 'main.py', '.', '--analyzers', 'security,quality',
             '--format', 'json', '--output', out_dir, '-q'],
            capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60,
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        )
        assert result.returncode == 0, \
            f"Exit code: {result.returncode}\nstderr: {result.stderr}"
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


def test_should_fail():
    """should_fail fonksiyonu doğru seviyeleri tespit etmeli."""
    from engine import should_fail

    results = {
        'Security': {
            'summary': {'critical': 0, 'high': 2, 'medium': 5,
                        'low': 0, 'info': 0}
        }
    }
    assert should_fail(results, 'critical') is False
    assert should_fail(results, 'high') is True
    assert should_fail(results, 'medium') is True
    assert should_fail(results, 'low') is True

    results_empty = {'Quality': {'summary': {}}}
    assert should_fail(results_empty, 'critical') is False


def test_full_run_parallel():
    """--parallel seçeneğiyle tam pipeline."""
    out_dir = tempfile.mkdtemp(prefix='test-health-parallel-')
    try:
        result = subprocess.run(
            [sys.executable, 'main.py', '.', '--format', 'json',
             '--output', out_dir, '-q', '--parallel', '2'],
            capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=120,
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        )
        assert result.returncode == 0, \
            f"Exit code: {result.returncode}\nstderr: {result.stderr}"
        assert os.path.exists(os.path.join(out_dir, 'health-report.json'))
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)
