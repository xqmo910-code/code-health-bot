"""Güvenlik analizi — secret tespiti, riskli fonksiyon, SQL injection."""

import os
import re
import time
from dataclasses import dataclass
from typing import Any
from analyzers import AnalysisResult, BaseAnalyzer, Issue, IssueCategory, Severity


@dataclass(frozen=True)
class RiskPattern:
    pattern: str
    severity: Severity
    message: str
    suggestion: str
    is_disabled: bool = False


class SecurityAnalyzer(BaseAnalyzer):
    _OWN_ANALYZER_MODULES = frozenset({
        'security_analyzer.py', 'performance_analyzer.py', 'quality_analyzer.py',
        'test_analyzer.py', 'duplication_analyzer.py', 'dependency_analyzer.py',
        '_cross_file.py',
    })
    _OWN_AI_MODULES = frozenset({'prompts.py'})
    _OWN_ANALYZERS_DIR = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))
    _OWN_AI_DIR = os.path.realpath(os.path.join(os.path.dirname(_OWN_ANALYZERS_DIR), 'ai'))

    _RISKY_PATTERNS = [
        RiskPattern(r'\beval\s*\(', Severity.CRITICAL, "eval() kullanımı - kod enjeksiyon riski",
                    "eval() yerine ast.literal_eval() kullanın"),
        RiskPattern(r'\bexec\s*\(', Severity.CRITICAL, "exec() kullanımı - kod enjeksiyon riski",
                    "exec() kullanımından kaçının"),
        RiskPattern(r'subprocess\.(?:call|run|Popen)\s*\([^)]*shell\s*=\s*True', Severity.HIGH,
                    "subprocess'te shell=True kullanımı", "shell=False kullanın"),
        RiskPattern(r'\bos\.system\s*\(', Severity.HIGH, "os.system() kullanımı",
                    "subprocess modülünü güvenli bir şekilde kullanın"),
        RiskPattern(r'\b__import__\s*\(', Severity.MEDIUM, "Dinamik import kullanımı",
                    "Statik import tercih edin"),
        RiskPattern(r'(?<!re\.)\bcompile\s*\(', Severity.MEDIUM,
                    "Dinamik kod derleme (re.compile hariç)",
                    "Güvenli olmayan kod derleme riski"),
        RiskPattern(r'\bpickle\.loads?\s*\(', Severity.HIGH, "Pickle deserialization - RCE riski",
                    "JSON veya msgpack kullanın"),
        RiskPattern(r'\bmarshal\.loads?\s*\(', Severity.HIGH, "Marshal deserialization - RCE riski",
                    "Güvenli formatları tercih edin"),
        RiskPattern(r'\byaml\.load\s*\([^)]*\)(?!.*Loader)', Severity.HIGH,
                    "Güvenli olmayan YAML yükleme", "yaml.safe_load() kullanın"),
        RiskPattern(r'\bjsonpickle\.decode\s*\(', Severity.MEDIUM,
                    "jsonpickle deserialization riski", "JSON veya msgpack kullanın"),
        RiskPattern(r'\bnew\s+Function\s*\(', Severity.HIGH,
                    "Dinamik Function() oluşturma - kod enjeksiyon riski",
                    "Dinamik kod çalıştırmaktan kaçının"),
        RiskPattern(r'child_process\.(?:exec|execSync)\s*\(', Severity.HIGH,
                    "child_process.exec kullanımı - komut enjeksiyon riski",
                    "child_process.execFile veya execFileSync kullanın"),
        RiskPattern(r'\b(?:shell_exec|passthru)\s*\(', Severity.HIGH,
                    "Komut çalıştırma fonksiyonu kullanımı - enjeksiyon riski",
                    "Kullanıcı girdilerini sanitize edin veya güvenli API kullanın"),
    ]

    def __init__(self):
        super().__init__()
        self.name = "Security"
        self.description = "Güvenlik açıkları, secret'lar ve riskli kod tespiti"
        self.category = IssueCategory.SECURITY

    def _is_internal_definition_file(self, file_path: str, content: str) -> bool:
        """Yalnızca code-health-bot'un kendi kural tanımlama dosyalarını hariç tut.

        Taranan kullanıcı projelerindeki config.py, client.py, prompts.py veya tests/
        klasörleri asla atlanmaz.
        """
        if not file_path:
            return False
        if os.path.exists(file_path):
            real_path = os.path.realpath(file_path)
            real_dir = os.path.dirname(real_path)
            basename = os.path.basename(real_path)
            if real_dir == self._OWN_ANALYZERS_DIR and basename in self._OWN_ANALYZER_MODULES:
                return True
            if real_dir == self._OWN_AI_DIR and basename in self._OWN_AI_MODULES:
                return True
            return False
        norm = file_path.replace('\\', '/')
        if '/' not in norm and norm in self._OWN_ANALYZER_MODULES:
            low_content = content.lower()
            if any(tok in low_content for tok in (
                '_risky_patterns', 'riskpattern(', 'loopcheck(', 'linecheck(', 'risky_patterns'
            )):
                return True
            if 'severity.' in low_content and "r'" in low_content:
                return True
        return False

    def analyze(self, file_path: str, content: str, config: Any) -> AnalysisResult:
        start = time.time()
        result = AnalysisResult(analyzer_name=self.name)
        lines = content.split('\n')
        result.files_analyzed = 1
        is_self_file = self._is_internal_definition_file(file_path, content)
        if not is_self_file:
            self._check_secrets(file_path, lines, result, config)
            for i, line in enumerate(lines, 1):
                stripped = line.strip()
                # Skip comment-only lines
                if self._is_comment(stripped) or self._is_empty(stripped):
                    continue
                for rp in self._RISKY_PATTERNS:
                    if getattr(rp, 'is_disabled', False):
                        continue
                    if re.search(rp.pattern, line):
                        result.add_issue(Issue(
                            file_path=file_path, line_number=i, message=rp.message,
                            severity=rp.severity, category=self.category,
                            code_snippet=stripped[:100], suggestion=rp.suggestion,
                            rule_id="SEC002"))
            self._check_sql_injection(file_path, lines, result)
            self._check_crypto(file_path, content, result)
            self._check_path_traversal(file_path, lines, result)
        result.execution_time = time.time() - start
        return result

    _PLACEHOLDER_TOKENS = ('your-', 'your_', '<your', 'changeme', 'replace-me', 'replace_me', 'placeholder', 'example-key')

    def _check_secrets(self, file_path, lines, result, config):
        patterns = [
            r'(?i)(api[_-]?key|apikey)\s*(?::=|=|:)\s*["\'][^"\']{8,}["\']',
            r'(?i)(secret|passwd|password|pwd)\s*(?::=|=|:)\s*["\'][^"\']{4,}["\']',
            r'(?i)(access[_-]?token|auth[_-]?token)\s*(?::=|=|:)\s*["\'][^"\']{8,}["\']',
            r'(?i)(private[_-]?key)\s*(?::=|=|:)\s*["\'][^"\']+["\']',
            r'-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----',
            r'(?i)aws[_-]?secret[_-]?access[_-]?key\s*(?::=|=|:)\s*["\'][^"\']+["\']',
            r'(?i)connection_string\s*=\s*["\'][^"\']+["\']']
        user_patterns = getattr(config, 'extra_secret_patterns', None)
        if not user_patterns:
            sec_cfg = getattr(config, 'security', None)
            if sec_cfg is not None:
                user_patterns = getattr(sec_cfg, 'extra_secret_patterns', None)
        if not user_patterns:
            user_patterns = getattr(config, 'secret_patterns', None)
        if user_patterns:
            patterns.extend(user_patterns)
        seen_messages = set()
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if self._is_comment(stripped) or self._is_empty(stripped):
                continue
            lower_line = stripped.lower()
            if any(tok in lower_line for tok in self._PLACEHOLDER_TOKENS):
                continue
            for pattern in patterns:
                if re.search(pattern, line):
                    msg_key = (file_path, i)
                    if msg_key not in seen_messages:
                        seen_messages.add(msg_key)
                        result.add_issue(Issue(
                            file_path=file_path, line_number=i,
                            message="⚠️  Olası secret/credential tespit edildi",
                            severity=Severity.CRITICAL, category=self.category,
                            code_snippet=self._mask_secret(stripped),
                            suggestion="Secret'ları environment variable veya secret manager'dan okuyun",
                            rule_id="SEC001"))
                    break

    def _check_sql_injection(self, file_path, lines, result):
        patterns = [
            r'f["\'].*(?:SELECT|INSERT|UPDATE|DELETE|DROP).*(?:{)',
            r'\.format\s*\(.*(?:SELECT|INSERT|UPDATE|DELETE)',
            r'%s\s*.*(?:SELECT|INSERT|UPDATE|DELETE)',
            r'%\s*\(.*(?:SELECT|INSERT|UPDATE|DELETE)']
        for i, line in enumerate(lines, 1):
            for pattern in patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    result.add_issue(Issue(
                        file_path=file_path, line_number=i,
                        message="⚠️  Olası SQL injection riski",
                        severity=Severity.CRITICAL, category=self.category,
                        code_snippet=line.strip()[:100],
                        suggestion="Parametrik sorgular veya ORM kullanın",
                        rule_id="SEC003"))
                    break

    def _check_crypto(self, file_path, content, result):
        weak_crypto = [
            (r'hashlib\.md5\s*\(', "MD5 zayıf bir hash algoritmasıdır"),
            (r'hashlib\.sha1\s*\(', "SHA-1 zayıf bir hash algoritmasıdır"),
            (r'DES\b', "DES şifreleme güvenli değildir"),
            (r'RC4\b', "RC4 şifreleme güvenli değildir"),
            (r'math\.random\s*\(', "Tahmin edilebilir rastgele sayı üretimi"),
            (r'random\.random\s*\(', "random modülü kriptografik olarak güvenli değil"),
            (r'random\.choice\s*\(', "random modülü kriptografik olarak güvenli değil")]
        for i, line in enumerate(content.split('\n'), 1):
            for pattern, message in weak_crypto:
                if re.search(pattern, line):
                    result.add_issue(Issue(
                        file_path=file_path, line_number=i,
                        message=f"Zayıf kripto: {message}",
                        severity=Severity.MEDIUM, category=self.category,
                        code_snippet=line.strip()[:100],
                        suggestion="secrets veya cryptography modülünü kullanın",
                        rule_id="SEC004"))

    def _check_path_traversal(self, file_path, lines, result):
        patterns = [
            (r'open\s*\([^)]*\+[^)]*\)', Severity.HIGH,
             "Dinamik dosya yolu - path traversal riski"),
            (r'os\.path\.join\s*\([^)]*\+', Severity.MEDIUM,
             "Dinamik path oluşturma - doğrulama yapın"),
            (r'readFile\s*\([^)]*\+', Severity.HIGH,
             "Dinamik dosya okuma - path traversal riski")]
        for i, line in enumerate(lines, 1):
            for pattern, severity, message in patterns:
                if re.search(pattern, line):
                    result.add_issue(Issue(
                        file_path=file_path, line_number=i, message=message,
                        severity=severity, category=self.category,
                        code_snippet=line.strip()[:100],
                        suggestion="Dosya yollarını doğrulayın ve sanitize edin",
                        rule_id="SEC007"))

    def _mask_secret(self, text: str) -> str:
        return re.sub(r'(["\'])([^"\']{4})[^"\']*\1', r'\g<1>\g<2>****\1', text)
