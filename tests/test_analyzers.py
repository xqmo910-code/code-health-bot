"""Analyzer testleri — quality, security, performance, test, dup, dep."""

from config import AnalysisConfig
from analyzers.quality_analyzer import QualityAnalyzer


def _run_quality(code, filename='test.py'):
    """Quality analizörünü çalıştır ve sonucu döndür."""
    return QualityAnalyzer().analyze(filename, code, AnalysisConfig())


def test_quality_clean():
    code = '''def greet(name):
    message = "Hello " + name
    return message
'''
    r = _run_quality(code)
    q006 = [i for i in r.issues if i.rule_id == 'Q006']
    assert len(q006) == 0, f"Unexpected Q006: {q006}"
    assert r.score >= 90.0


def test_quality_long_function():
    r = _run_quality('def f():\n' + '    pass\n' * 60)
    issues = [i for i in r.issues if i.rule_id == 'Q002']
    assert len(issues) >= 1, "Should detect long function"


def test_quality_high_complexity():
    branches = ' elif '.join(f'x == {i}' for i in range(12))
    code = f'def f(x):\n    if {branches}:\n        pass\n    return x\n'
    r = _run_quality(code)
    issues = [i for i in r.issues if i.rule_id == 'Q004']
    assert len(issues) >= 1, "Should detect high complexity"


def test_quality_no_false_positive_empty_function():
    """Wrapper/delegate fonksiyonlar boş olmamalı — Q006 false positive engeli."""
    code = '''def add_issue(self, issue):
    self.issues.append(issue)

def add_metric(self, key, value):
    self.metrics[key] = value
'''
    r = _run_quality(code)
    q006 = [i for i in r.issues if i.rule_id == 'Q006']
    assert len(q006) == 0, f"Q006 false positive: {[i.message for i in q006]}"


def test_security_clean():
    from analyzers.security_analyzer import SecurityAnalyzer
    from config import AnalysisConfig
    sa = SecurityAnalyzer()
    r = sa.analyze('test.py', 'x = 1\ny = 2', AnalysisConfig())
    assert r.score == 100.0


def test_security_eval():
    from analyzers.security_analyzer import SecurityAnalyzer
    from config import AnalysisConfig
    sa = SecurityAnalyzer()
    r = sa.analyze('test.py', "eval(user_input)", AnalysisConfig())
    issues = [i for i in r.issues if 'eval' in i.message.lower()]
    assert len(issues) >= 1, "Should detect eval"


def test_security_self_file_exclusion():
    """security_analyzer kendi dosyasını false positive ile taratmamalı."""
    from analyzers.security_analyzer import SecurityAnalyzer
    from config import AnalysisConfig
    sa = SecurityAnalyzer()
    code_with_eval_pattern = r"""risky_patterns = [
    (r'eval\s*\(', Severity.CRITICAL, "eval() kullanımı"),
    (r'os\.system\s*\(', Severity.HIGH, "os.system() kullanımı"),
]"""
    r = sa.analyze('security_analyzer.py', code_with_eval_pattern, AnalysisConfig())
    real_issues = [i for i in r.issues if 'eval' in i.message.lower() or 'os.system' in i.message.lower()]
    assert len(real_issues) == 0, f"False positive detected: {[i.message for i in real_issues]}"


def test_performance_clean():
    from analyzers.performance_analyzer import PerformanceAnalyzer
    from config import AnalysisConfig
    pa = PerformanceAnalyzer()
    r = pa.analyze('test.py', 'x = [1, 2, 3]\nresult = [i * 2 for i in x]', AnalysisConfig())
    assert r.score == 100.0


def test_performance_loop_db():
    from analyzers.performance_analyzer import PerformanceAnalyzer
    from config import AnalysisConfig
    code = '''for user in users:
    db.query(user.id)
    result = db.filter(user.name)
'''
    pa = PerformanceAnalyzer()
    r = pa.analyze('test.py', code, AnalysisConfig())
    issues = [i for i in r.issues if 'PERF002' in i.rule_id]
    assert len(issues) >= 1, "Should detect N+1 query in loop"


def test_performance_no_false_positive_get_in_loop():
    """Döngü içinde dict.get() N+1 olarak tespit edilmemeli."""
    from analyzers.performance_analyzer import PerformanceAnalyzer
    from config import AnalysisConfig
    code = '''for item in items:
    val = data.get("key", None)
    other = config.get("setting")
'''
    pa = PerformanceAnalyzer()
    r = pa.analyze('test.py', code, AnalysisConfig())
    n1_issues = [i for i in r.issues if i.rule_id == 'PERF002']
    assert len(n1_issues) == 0, f"False positive PERF002: {[i.message for i in n1_issues]}"


def test_performance_no_false_positive_string_import_star():
    """String içindeki 'from X import *' N+1 olarak tespit edilmemeli."""
    from analyzers.performance_analyzer import PerformanceAnalyzer
    from config import AnalysisConfig
    code = '''"""from X import kullanımı tespit et."""
message="Wildcard import kullanımı (from X import *)",
'''
    pa = PerformanceAnalyzer()
    r = pa.analyze('performance_analyzer.py', code, AnalysisConfig())
    star_issues = [i for i in r.issues if i.rule_id == 'PERF004']
    assert len(star_issues) == 0, f"False positive PERF004: {[i.message for i in star_issues]}"


def test_test_coverage_source():
    from analyzers.test_analyzer import TestAnalyzer
    from config import AnalysisConfig
    ta = TestAnalyzer()
    r = ta.analyze('main.py', 'def hello(): pass', AnalysisConfig())
    assert r.files_analyzed == 1


def test_test_coverage_test_file():
    from analyzers.test_analyzer import TestAnalyzer
    from config import AnalysisConfig
    ta = TestAnalyzer()
    r = ta.analyze('test_main.py', 'def test_hello(): assert True', AnalysisConfig())
    assert r.metrics.get('test_functions', 0) >= 1


def test_test_is_test_file():
    from analyzers.test_analyzer import TestAnalyzer
    ta = TestAnalyzer()
    assert ta._is_test_file('test_main.py') is True
    assert ta._is_test_file('main_test.py') is True
    assert ta._is_test_file('main.py') is False


def test_dup_clean():
    from analyzers.duplication_analyzer import DuplicationAnalyzer
    from config import AnalysisConfig
    da = DuplicationAnalyzer()
    code = 'line_a\nline_b\nline_c\nline_d\nline_e\nline_f\n'
    r = da.analyze('test.py', code, AnalysisConfig())
    assert r.metrics.get('internal_duplicates', 0) == 0


def test_dup_detect():
    from analyzers.duplication_analyzer import DuplicationAnalyzer
    from config import AnalysisConfig
    da = DuplicationAnalyzer()
    block = '''def process_user(user):
    name = user.get("name", "")
    email = user.get("email", "")
    age = user.get("age", 0)
    status = "active" if age > 18 else "minor"
    return {"name": name, "email": email, "status": status}

# Some separator
x = 1
y = 2
z = x + y

def process_user(user):
    name = user.get("name", "")
    email = user.get("email", "")
    age = user.get("age", 0)
    status = "active" if age > 18 else "minor"
    return {"name": name, "email": email, "status": status}
'''
    r = da.analyze('test.py', block, AnalysisConfig())
    assert r.metrics.get('internal_duplicates', 0) >= 1, "Should detect duplication"


def test_dep_requirements():
    from analyzers.dependency_analyzer import DependencyAnalyzer
    from config import AnalysisConfig
    dep = DependencyAnalyzer()
    content = 'requests==2.28.0\nflask==2.3.0\n'
    r = dep.analyze('requirements.txt', content, AnalysisConfig())
    assert r.metrics.get('total_packages', 0) == 2


def test_dep_unpinned():
    from analyzers.dependency_analyzer import DependencyAnalyzer
    from config import AnalysisConfig
    dep = DependencyAnalyzer()
    content = 'requests\nflask\n'
    r = dep.analyze('requirements.txt', content, AnalysisConfig())
    issues = [i for i in r.issues if i.rule_id == 'DEP001']
    assert len(issues) >= 1, "Should detect unpinned versions"
