"""Rapor oluşturma testleri — HTML, JSON, SARIF."""

import json
import os
import shutil
import tempfile


def _run_report_test(ReportClass, ext, results, check_fn):
    """Ortak rapor test deseni — oluştur, üret, kontrol et."""
    tmp = tempfile.mkdtemp()
    try:
        report = ReportClass('test-project')
        path = report.generate(results, os.path.join(tmp, f'report.{ext}'))
        check_fn(path)
    finally:
        shutil.rmtree(tmp)


def test_html_report():
    from reports.html_report import HTMLReport
    results = {
        'Quality': {
            'score': 80,
            'summary': {
                'critical': 0, 'high': 1,
                'medium': 2, 'low': 3, 'info': 0
            },
            'issues': [{
                'severity': 'high', 'file': 'x.py',
                'line': 1, 'message': 'test',
                'suggestion': 'fix', 'snippet': 'code'
            }],
            'metrics': {}, 'files_analyzed': 10,
            'execution_time': 0.5
        },
    }

    def check(path):
        assert os.path.exists(path)
        assert os.path.getsize(path) > 1000

    _run_report_test(HTMLReport, 'html', results, check)


def test_json_report():
    from reports.json_report import JSONReport
    results = {
        'Quality': {
            'score': 80, 'summary': {}, 'issues': [],
            'metrics': {}, 'files_analyzed': 10,
            'execution_time': 0.5,
        },
    }

    def check(path):
        with open(path) as f:
            data = json.load(f)
        assert data['overall']['score'] == 80
        assert data['meta']['project_name'] == 'test-project'

    _run_report_test(JSONReport, 'json', results, check)


def test_sarif_report():
    from reports.sarif_report import SARIFReport
    results = {
        'Quality': {
            'score': 80, 'summary': {'high': 1},
            'issues': [{
                'severity': 'high', 'file': 'x.py',
                'line': 10, 'column': 5, 'message': 'Too complex',
                'suggestion': 'Refactor', 'rule': 'Q004',
                'snippet': 'code'
            }],
            'metrics': {}, 'files_analyzed': 10,
            'execution_time': 0.5,
        },
    }

    def check(path):
        assert os.path.exists(path)
        with open(path) as f:
            data = json.load(f)
        assert data['version'] == '2.1.0'
        assert len(data['runs']) == 1
        run = data['runs'][0]
        assert len(run['results']) == 1
        assert run['results'][0]['ruleId'] == 'Q004'
        assert run['results'][0]['level'] == 'error'
        assert len(run['tool']['driver']['rules']) == 1

    _run_report_test(SARIFReport, 'sarif', results, check)
