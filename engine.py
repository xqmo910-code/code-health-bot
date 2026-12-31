"""Analiz motoru — tüm analizörleri çalıştırır ve sonuçları birleştirir."""

import logging
import os
import time
from typing import Any, Dict, Optional

from analyzers.dependency_analyzer import DependencyAnalyzer
from analyzers.duplication_analyzer import DuplicationAnalyzer
from analyzers.performance_analyzer import PerformanceAnalyzer
from analyzers.quality_analyzer import QualityAnalyzer
from analyzers.security_analyzer import SecurityAnalyzer
from analyzers.test_analyzer import TestAnalyzer
from config import AnalysisConfig
from reports.html_report import HTMLReport
from reports.json_report import JSONReport
from reports.sarif_report import SARIFReport
from utils.colors import Colors, print_analyzer_result
from utils.diff import apply_diff_filter, get_changed_files
from utils.file_scanner import FileScanner
from utils.ignore_utils import SastIgnore, should_skip_issue
from utils.metrics import SEVERITY_WEIGHTS, calculate_asymptotic_score

logger = logging.getLogger('code-health-bot.engine')

ANALYZER_CLASSES = {
    'quality': QualityAnalyzer, 'security': SecurityAnalyzer,
    'performance': PerformanceAnalyzer, 'test': TestAnalyzer,
    'duplication': DuplicationAnalyzer, 'dependency': DependencyAnalyzer}

# LLM analizörleri lazy import — sadece --llm kullanıldığında yüklenir
_llm_analyzers_cache: Dict[str, Any] = {}
REPORT_GENERATORS = {
    'html': HTMLReport, 'json': JSONReport, 'sarif': SARIFReport}


def _create_combined_result(analyzer_name: str) -> Dict[str, Any]:
    return {'analyzer': analyzer_name, 'score': 0, 'summary': {},
            'issues': [], 'metrics': {}, 'files_analyzed': 0, 'execution_time': 0}


def _merge_file_result(combined: Dict[str, Any], result) -> None:
    combined['issues'].extend(i.to_dict() for i in result.issues)
    combined['files_analyzed'] += result.files_analyzed
    combined['execution_time'] += result.execution_time
    for key, val in result.metrics.items():
        if key not in combined['metrics']:
            combined['metrics'][key] = val
        elif isinstance(val, (int, float)):
            prev = combined['metrics'].get(key)
            if isinstance(prev, (int, float)):
                if '_ratio' in key or '_percentage' in key:
                    wkey = f'_w_{key}'
                    prev_w = combined['metrics'].get(wkey, 1)
                    combined['metrics'][key] = (prev * prev_w + val) / (prev_w + 1)
                    combined['metrics'][wkey] = prev_w + 1
                else:
                    combined['metrics'][key] = prev + val


def _calculate_score(combined: Dict[str, Any]) -> float:
    files_count = combined['files_analyzed']
    penalty = sum(SEVERITY_WEIGHTS.get(i.get('severity', 'low'), 0)
                  for i in combined['issues'])
    return calculate_asymptotic_score(files_count, penalty)


def _finalize_result(combined: Dict[str, Any]) -> None:
    combined['score'] = _calculate_score(combined)
    combined['metrics'] = {k: v for k, v in combined['metrics'].items()
                           if not k.startswith('_w_')}
    summary = {}
    for issue in combined['issues']:
        sev = issue.get('severity', 'low')
        summary[sev] = summary.get(sev, 0) + 1
    combined['summary'] = summary


def _filter_ignored_issues(
    combined: Dict[str, Any],
    file_contents: Dict[str, str],
    sast_ignore: SastIgnore,
) -> None:
    """Remove issues suppressed by inline # sast-ignore: or .sastignore."""
    if not sast_ignore:
        return
    kept = []
    removed = 0
    for issue_dict in combined['issues']:
        file_path = issue_dict.get('file', '')
        line_number = issue_dict.get('line', 0)
        rule_id = issue_dict.get('rule', '')
        content = file_contents.get(file_path, '')
        inline_ignores = {}
        if content:
            from utils.ignore_utils import parse_inline_ignores
            inline_ignores = parse_inline_ignores(file_path, content)
        if should_skip_issue(file_path, line_number, rule_id,
                             inline_ignores, sast_ignore):
            removed += 1
            continue
        kept.append(issue_dict)
    if removed:
        logger.info("SastIgnore: %d issues suppressed", removed)
        combined['issues'] = kept


def _safe_merge(analyzer, file_path, content, config, combined):
    try:
        result = analyzer.analyze(file_path, content, config)
        _merge_file_result(combined, result)
    except Exception as e:
        logger.warning("%s: %s", file_path, e)
        print(f"  {Colors.RED}⚠️  {file_path}: {e}{Colors.RESET}")


def _run_parallel(analyzer, file_contents, config, combined):
    from concurrent.futures import ThreadPoolExecutor, as_completed
    with ThreadPoolExecutor(max_workers=config.parallel) as executor:
        futures = {
            executor.submit(_safe_merge, analyzer, fp, c, config, combined): fp
            for fp, c in file_contents.items()}
        for future in as_completed(futures):
            future.result()


def _prepare_files(target_dir, config):
    scanner = FileScanner(config)
    print(f"\n{Colors.CYAN}📁 Dizin taranıyor: {target_dir}{Colors.RESET}")
    try:
        files = scanner.scan(target_dir)
    except FileNotFoundError as e:
        raise SystemExit(f"❌ Hata: {e}") from e
    logger.debug("Taranan dosya sayısı: %d", len(files))
    changed_files = None
    if config.diff_ref:
        print(f"{Colors.YELLOW}🔀 Diff modu: {config.diff_ref}{Colors.RESET}")
        changed_files = get_changed_files(target_dir, config.diff_ref)
    file_contents = scanner.read_all(files)
    return apply_diff_filter(file_contents, changed_files, target_dir)


def _is_test_basename(file_path: str) -> bool:
    """Test dosyası mı? (test_*, *_test, .spec., .test.)"""
    import re
    bn = os.path.basename(file_path)
    return bool(re.search(
        r'(?:^test_|_test\.py$|\.test\.|\.spec\.|Test\.java$|Tests\.java$|_test\.go$|_test\.rb$)',
        bn))


def _call_analyze_project(analyzer, name, file_contents, config, target_dir=None):
    if name == 'test':
        source_files = [f for f in file_contents if not _is_test_basename(f)]
        test_files = [f for f in file_contents if _is_test_basename(f)]
        return analyzer.analyze_project(source_files, test_files, config)
    if target_dir is not None and name == 'dependency':
        return analyzer.analyze_project(file_contents, config, target_dir=target_dir)
    return analyzer.analyze_project(file_contents, config)


def _run_single_analyzer(analyzer, name, file_contents, config, sast_ignore, target_dir=None):
    combined = _create_combined_result(analyzer.name)
    start = time.time()
    if config.parallel > 0 and len(file_contents) > 10:
        _run_parallel(analyzer, file_contents, config, combined)
    else:
        for fp, c in file_contents.items():
            _safe_merge(analyzer, fp, c, config, combined)
    if hasattr(analyzer, 'analyze_project'):
        try:
            _merge_file_result(
                combined,
                _call_analyze_project(analyzer, name, file_contents, config, target_dir))
        except Exception as e:
            logger.warning("Proje analizi (%s): %s", name, e)
            print(f"  {Colors.RED}⚠️  Proje analizi ({name}): {e}{Colors.RESET}")
    _filter_ignored_issues(combined, file_contents, sast_ignore)
    _finalize_result(combined)
    return combined, time.time() - start


def run_analysis(target_dir, config):
    results = {}
    file_contents = _prepare_files(target_dir, config)
    has_dep_files = False
    if not file_contents:
        scanner = FileScanner(config)
        if os.path.isdir(target_dir) and scanner.scan_dependency_files(target_dir):
            has_dep_files = True
        else:
            print(f"{Colors.YELLOW}⚠️  Analiz edilecek dosya bulunamadı!{Colors.RESET}")
            return results
    sast_ignore = SastIgnore(target_dir)

    # LLM modu: statik yerine LLM analizörlerini kullan
    if config.use_llm:
        if not file_contents:
            return results
        llm_analyzers = _get_llm_analyzers(config)
        for name, analyzer in llm_analyzers.items():
            if name not in config.active_analyzers:
                continue
            print(f"\n{Colors.BLUE}🤖 {name.upper()} (LLM) analizi yapılıyor...{Colors.RESET}")
            combined, total_time = _run_single_analyzer(
                analyzer, name, file_contents, config, sast_ignore, target_dir=target_dir)
            results[analyzer.name] = combined
            print_analyzer_result(analyzer.name, combined['score'],
                                  len(combined['issues']), total_time)
        return results

    for name, AnalyzerClass in ANALYZER_CLASSES.items():
        if name not in config.active_analyzers:
            continue
        if not file_contents and not (has_dep_files and name == 'dependency'):
            continue
        print(f"\n{Colors.BLUE}🔍 {name.upper()} analizi yapılıyor...{Colors.RESET}")
        analyzer = AnalyzerClass()
        combined, total_time = _run_single_analyzer(
            analyzer, name, file_contents, config, sast_ignore, target_dir=target_dir)
        results[analyzer.name] = combined
        print_analyzer_result(analyzer.name, combined['score'],
                              len(combined['issues']), total_time)
    return results


def _get_llm_analyzers(config):
    """LLM analizörlerini lazy-load ile oluştur (global cache kullanır)."""
    global _llm_analyzers_cache
    if not _llm_analyzers_cache:
        try:
            from ai.client import create_client
            from ai.llm_analyzer import get_llm_analyzers
        except ImportError as e:
            raise SystemExit(
                f"❌ LLM modülü yüklenemedi: {e}\n"
                f"   ai/ dizininin eksiksiz olduğundan emin olun."
            ) from e

        client_kwargs = {
            'model': config.llm_model,
            'base_url': config.llm_api_base,
        }
        if config.llm_provider:
            client_kwargs['provider'] = config.llm_provider
        if config.llm_api_key:
            client_kwargs['api_key'] = config.llm_api_key

        try:
            client = create_client(**{k: v for k, v in client_kwargs.items() if v})
        except Exception as e:
            raise SystemExit(
                f"❌ LLM istemcisi oluşturulamadı: {e}\n"
                f"   LLM_API_KEY veya sağlayıcıya özel ortam değişkenini kontrol edin."
            ) from e

        _llm_analyzers_cache = get_llm_analyzers(client)
        # max_file_chars'ı config'den al
        for analyzer in _llm_analyzers_cache.values():
            if hasattr(analyzer, 'max_file_chars'):
                analyzer.max_file_chars = config.llm_max_file_chars
    return _llm_analyzers_cache


def generate_reports(results, config, project_name):
    output_dir = config.output_directory
    print(f"\n{Colors.CYAN}📄 Raporlar oluşturuluyor...{Colors.RESET}")
    for fmt in config.report_format.split(','):
        fmt = fmt.strip().lower()
        ReportClass = REPORT_GENERATORS.get(fmt)
        if not ReportClass:
            continue
        ext = 'sarif' if fmt == 'sarif' else fmt
        output_path = os.path.join(output_dir, f"health-report.{ext}")
        path = ReportClass(project_name).generate(results, output_path)
        print(f"  {Colors.GREEN}✅ {fmt.upper()} rapor: {path}{Colors.RESET}")


_SEVERITY_ORDER = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'info': 0}


def should_fail(results, fail_on):
    threshold = _SEVERITY_ORDER.get(fail_on, 4)
    for result in results.values():
        for sev, count in result.get('summary', {}).items():
            if count > 0 and _SEVERITY_ORDER.get(sev, 0) >= threshold:
                return True
    return False
