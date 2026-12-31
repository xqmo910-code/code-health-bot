"""
LLM tabanlı analizörler — mevcut BaseAnalyzer arayüzünü LLM API ile uygular.

Her analizör:
1. Dosyayı LLM'e gönderir (sadece belirli bir boyut sınırı altındakileri)
2. LLM'den structured JSON yanıt alır
3. Yanıtı mevcut Issue/AnalysisResult formatına dönüştürür

Büyük dosyalar chunk'lara bölünerek analiz edilir.
"""

import logging
import os
import time
from typing import Any, Dict, List, Optional

from ai.client import LLMClient, create_client
from ai.prompts import (
    SYSTEM_PROMPTS,
    USER_PROMPT_BUILDERS,
)
from analyzers import AnalysisResult, BaseAnalyzer, Issue, IssueCategory, Severity

logger = logging.getLogger('code-health-bot.ai.analyzer')

# LLM analizi için maksimum dosya boyutu (karakter) — bundan büyük dosyalar chunk'lanır
MAX_CHUNK_SIZE = 8000
# Chunk'lama sırasında overlap (karakter)
CHUNK_OVERLAP = 500


def _count_lines(content: str) -> int:
    """İçerikteki satır sayısı."""
    return content.count('\n') + (1 if content and not content.endswith('\n') else 0)


class LLMAnalyzer(BaseAnalyzer):
    """LLM ile çalışan genel analizör. Her kategori için subclass kullanılır."""

    analyzer_key: str = ''          # 'quality', 'security', vb.
    max_file_chars: int = 12000     # Bu boyuttan büyük dosyalar chunk'lanır

    def __init__(self, client: Optional[LLMClient] = None):
        super().__init__()
        self.client = client or create_client()
        self.name = self.analyzer_key.capitalize() if self.analyzer_key else 'LLM'
        self.description = f'LLM tabanlı {self.name} analizi'

    def analyze(self, file_path: str, content: str, config: Any) -> AnalysisResult:
        """Tek bir dosyayı LLM ile analiz et."""
        start = time.time()
        result = AnalysisResult(analyzer_name=self.name)
        result.files_analyzed = 1

        # Boş dosya
        if not content.strip():
            result.add_metric('total_lines', 0)
            result.execution_time = time.time() - start
            return result

        lines = content.split('\n')
        result.add_metric('total_lines', len(lines))

        # İkili dosyaları atla (null byte kontrolü)
        if '\0' in content:
            result.execution_time = time.time() - start
            return result

        # Prompt seç
        system_prompt = SYSTEM_PROMPTS.get(self.analyzer_key, '')
        user_builder = USER_PROMPT_BUILDERS.get(self.analyzer_key)
        if not system_prompt or not user_builder:
            logger.warning('%s için prompt bulunamadı, atlanıyor', self.analyzer_key)
            result.execution_time = time.time() - start
            return result

        # Küçük dosyalar: tek seferde analiz et
        if len(content) <= self.max_file_chars:
            llm_result = self._call_llm(system_prompt, user_builder, file_path, content)
            self._convert_issues(llm_result, file_path, result)
            self._merge_metrics(llm_result, result)
        else:
            # Büyük dosyalar: chunk'la
            self._analyze_chunked(system_prompt, user_builder, file_path, content, result)

        result.execution_time = time.time() - start
        return result

    def analyze_project(
        self, all_files: Dict[str, str], config: Any
    ) -> AnalysisResult:
        """Proje çapında analiz (alt sınıflar override edebilir)."""
        result = AnalysisResult(analyzer_name=self.name)
        result.files_analyzed = len(all_files)
        # Varsayılan: her dosyayı ayrı analiz et
        for fp, content in all_files.items():
            sub = self.analyze(fp, content, config)
            result.issues.extend(sub.issues)
            for k, v in sub.metrics.items():
                if k not in result.metrics:
                    result.metrics[k] = v
                elif isinstance(v, (int, float)):
                    result.metrics[k] = result.metrics.get(k, 0) + v
        return result

    def _call_llm(
        self,
        system_prompt: str,
        user_builder,
        file_path: str,
        content: str,
    ) -> Dict[str, Any]:
        """LLM'e tek bir dosya için istek gönder."""
        user_prompt = user_builder(file_path, content)
        try:
            return self.client.analyze_code(system_prompt, user_prompt)
        except Exception as e:
            logger.warning('LLM analizi başarısız (%s): %s', file_path, e)
            return {'issues': [], 'metrics': {}, 'score_hint': 100, '_error': str(e)}

    def _analyze_chunked(
        self,
        system_prompt: str,
        user_builder,
        file_path: str,
        content: str,
        result: AnalysisResult,
    ) -> None:
        """Büyük dosyayı chunk'lara bölerek analiz et."""
        lines = content.split('\n')
        total_lines = len(lines)

        # Chunk boyutunu satır cinsinden hesapla
        avg_line_len = max(1, len(content) // max(total_lines, 1))
        chunk_lines = max(50, MAX_CHUNK_SIZE // max(avg_line_len, 1))
        overlap_lines = max(10, CHUNK_OVERLAP // max(avg_line_len, 1))

        chunk_start = 0
        chunk_num = 0
        while chunk_start < total_lines:
            chunk_end = min(chunk_start + chunk_lines, total_lines)
            chunk = '\n'.join(lines[chunk_start:chunk_end])
            chunk_label = f'{file_path}#chunk{chunk_num}'

            llm_result = self._call_llm(system_prompt, user_builder, chunk_label, chunk)

            # Satır numaralarını ayarla (chunk offset)
            for issue_dict in llm_result.get('issues', []):
                raw_line = issue_dict.get('line', 0)
                if raw_line > 0:
                    issue_dict['line'] = raw_line + chunk_start
                # 0 ise olduğu gibi bırak

            self._convert_issues(llm_result, file_path, result)
            self._merge_metrics(llm_result, result)

            chunk_start = chunk_end - overlap_lines
            chunk_num += 1

            # Sonsuz döngü koruması
            if chunk_start <= 0:
                chunk_start = chunk_end

    @staticmethod
    def _convert_issues(
        llm_result: Dict[str, Any],
        file_path: str,
        result: AnalysisResult,
    ) -> None:
        """LLM JSON yanıtını Issue listesine dönüştür."""
        for item in llm_result.get('issues', []):
            severity_str = item.get('severity', 'low').lower()
            try:
                severity = Severity(severity_str)
            except ValueError:
                severity = Severity.LOW

            issue = Issue(
                file_path=file_path,
                line_number=item.get('line', 0),
                column=item.get('column', 0),
                message=item.get('message', ''),
                severity=severity,
                category=IssueCategory.QUALITY,
                code_snippet=item.get('snippet', ''),
                suggestion=item.get('suggestion', ''),
                rule_id=item.get('rule_id', f'LLM_{severity_str.upper()}'),
            )
            result.add_issue(issue)

    @staticmethod
    def _merge_metrics(
        llm_result: Dict[str, Any],
        result: AnalysisResult,
    ) -> None:
        """LLM'den gelen metrikleri sonuca ekle."""
        for key, val in llm_result.get('metrics', {}).items():
            if isinstance(val, (int, float, str)):
                result.add_metric(key, val)


# ── Kategori-specific analizörler ─────────────────────────────

class LLMQualityAnalyzer(LLMAnalyzer):
    """LLM tabanlı kod kalitesi analizi."""
    analyzer_key = 'quality'

    def __init__(self, client: Optional[LLMClient] = None):
        super().__init__(client)
        self.name = 'Quality'
        self.description = 'LLM tabanlı kod kalitesi ve bakım kolaylığı analizi'
        self.category = IssueCategory.QUALITY


class LLMSecurityAnalyzer(LLMAnalyzer):
    """LLM tabanlı güvenlik analizi."""
    analyzer_key = 'security'

    def __init__(self, client: Optional[LLMClient] = None):
        super().__init__(client)
        self.name = 'Security'
        self.description = 'LLM tabanlı güvenlik açığı ve secret tespiti'
        self.category = IssueCategory.SECURITY


class LLMPerformanceAnalyzer(LLMAnalyzer):
    """LLM tabanlı performans analizi."""
    analyzer_key = 'performance'

    def __init__(self, client: Optional[LLMClient] = None):
        super().__init__(client)
        self.name = 'Performance'
        self.description = 'LLM tabanlı performans ve verimlilik analizi'
        self.category = IssueCategory.PERFORMANCE


class LLMTestAnalyzer(LLMAnalyzer):
    """LLM tabanlı test coverage analizi."""
    analyzer_key = 'test'

    def __init__(self, client: Optional[LLMClient] = None):
        super().__init__(client)
        self.name = 'Test Coverage'
        self.description = 'LLM tabanlı test kapsamı ve kalitesi analizi'
        self.category = IssueCategory.TEST

    def analyze_project(
        self, all_files: Dict[str, str], config: Any
    ) -> AnalysisResult:
        """Proje çapında test analizi — test/source eşleştirmesi."""
        result = AnalysisResult(analyzer_name=self.name)
        result.files_analyzed = len(all_files)

        source_files = [f for f in all_files if not _is_test_basename(f)]
        test_files = [f for f in all_files if _is_test_basename(f)]

        # Her kaynak dosyayı test varlığı açısından değerlendir
        for sf in source_files:
            has_test = _has_corresponding_test(sf, test_files)
            if not has_test:
                result.add_issue(Issue(
                    file_path=sf, line_number=1,
                    message=f"Test dosyası bulunamadı: {os.path.basename(sf)}",
                    severity=Severity.MEDIUM, category=IssueCategory.TEST,
                    suggestion=f"Bu dosya için test yazın",
                    rule_id='TEST001',
                ))

        # Mevcut test dosyalarını LLM ile analiz et
        system_prompt = SYSTEM_PROMPTS.get('test', '')
        user_builder = USER_PROMPT_BUILDERS.get('test')
        if system_prompt and user_builder:
            for fp, content in all_files.items():
                try:
                    extra_test_info = (
                        f'\nBU PROJEDE ŞU TEST DOSYALARI VAR:\n' +
                        '\n'.join(f'  - {t}' for t in test_files)
                        if test_files else ''
                    )
                    user_prompt = user_builder(fp, content)
                    if extra_test_info:
                        user_prompt = user_prompt.replace(
                            '```\n\nBu dosyadaki',
                            f'```\n{extra_test_info}\n\nBu dosyadaki',
                        )
                    llm_result = self.client.analyze_code(system_prompt, user_prompt)
                    LLMAnalyzer._convert_issues(llm_result, fp, result)
                    LLMAnalyzer._merge_metrics(llm_result, result)
                except Exception as e:
                    logger.warning('LLM test analizi (%s): %s', fp, e)

        return result


class LLMDuplicationAnalyzer(LLMAnalyzer):
    """LLM tabanlı kod tekrarı analizi."""
    analyzer_key = 'duplication'

    def __init__(self, client: Optional[LLMClient] = None):
        super().__init__(client)
        self.name = 'Duplication'
        self.description = 'LLM tabanlı kod tekrarı ve benzerlik analizi'
        self.category = IssueCategory.DUPLICATION


class LLMDependencyAnalyzer(LLMAnalyzer):
    """LLM tabanlı bağımlılık analizi."""
    analyzer_key = 'dependency'

    def __init__(self, client: Optional[LLMClient] = None):
        super().__init__(client)
        self.name = 'Dependencies'
        self.description = 'LLM tabanlı bağımlılık ve import analizi'
        self.category = IssueCategory.DEPENDENCY


# ── Yardımcılar ────────────────────────────────────────────────

def _is_test_basename(file_path: str) -> bool:
    """Test dosyası mı?"""
    import re
    bn = os.path.basename(file_path)
    return bool(re.search(
        r'(?:^test_|_test\.py$|\.test\.|\.spec\.|Test\.java$|Tests\.java$|_test\.go$|_test\.rb$)',
        bn,
    ))


def _has_corresponding_test(source_file: str, test_files: List[str]) -> bool:
    """Kaynak dosyanın karşılık gelen testi var mı?"""
    base = os.path.splitext(os.path.basename(source_file))[0]
    for tf in test_files:
        tf_base = os.path.splitext(os.path.basename(tf))[0]
        # test_base.py ↔ base.py veya base_test.py ↔ base.py
        if tf_base == f'test_{base}' or tf_base == f'{base}_test':
            return True
        if tf_base == base and tf != source_file:
            # Aynı isimli ama farklı dizinde
            return True
    return False


def get_llm_analyzers(client: Optional[LLMClient] = None) -> Dict[str, LLMAnalyzer]:
    """Tüm LLM analizörlerini döndür (engine'e tak-çalıştır uyumlu)."""
    c = client or create_client()
    return {
        'quality': LLMQualityAnalyzer(c),
        'security': LLMSecurityAnalyzer(c),
        'performance': LLMPerformanceAnalyzer(c),
        'test': LLMTestAnalyzer(c),
        'duplication': LLMDuplicationAnalyzer(c),
        'dependency': LLMDependencyAnalyzer(c),
    }
