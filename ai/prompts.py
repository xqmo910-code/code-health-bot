"""
LLM tabanlı kod analizi için prompt şablonları.

Her analizör kategorisi için sistem prompt'u ve kullanıcı prompt şablonu içerir.
LLM'den structured JSON çıktısı istenir — her issue için
file, line, severity, category, message, suggestion, rule_id alanları.
"""

# ── Ortak çıktı formatı talimatı ───────────────────────────────

_OUTPUT_FORMAT = """
ÇIKTI FORMATI (KESİNLİKLE bu JSON yapısında, başka metin olmadan):
```json
{
  "issues": [
    {
      "line": <satır_numarası, integer, bilinmiyorsa 1>,
      "severity": "critical|high|medium|low|info",
      "message": "<Türkçe, kısa ve net açıklama>",
      "suggestion": "<Türkçe, düzeltme önerisi>",
      "rule_id": "<RULE_XXX>"
    }
  ],
  "metrics": {
    "<metrik_adı>": <değer>
  },
  "score_hint": <0-100 arası kalite puanı tahmini, integer>
}
```

KURALLAR:
- SADECE gerçek sorunları raporla. False positive üretme.
- Her issue için spesifik satır numarası ver (1 tabanlı). Bilmiyorsan 1 yaz.
- Cevabın sadece geçerli JSON olmalı, ```json ``` blokları OLMADAN.
"""

# ── Quality ────────────────────────────────────────────────────

QUALITY_SYSTEM = f"""Sen bir Kıdemli Kod Kalitesi Uzmanısın.
Bir kaynak kod dosyasını inceleyerek şu sorunları tespit et:

ANALIZ KAPSAMI:
1. **Fonksiyon Uzunluğu**: 50 satırdan uzun fonksiyonlar (MEDIUM)
2. **Yüksek Kompleksite**: İç içe if/for/while, çok fazla dallanma (HIGH)
3. **Fazla Parametre**: 5'ten fazla parametre alan fonksiyonlar (LOW)
4. **Derin Nesting**: 4 seviyeden fazla iç içe blok (MEDIUM)
5. **Boş Fonksiyonlar**: Sadece 'pass' içeren veya tamamen boş fonksiyonlar (LOW)
6. **Kod Tekrarı**: Aynı dosya içinde bariz copy-paste (MEDIUM)
7. **Uzun Dosya**: 500 satırdan uzun dosyalar (MEDIUM)
8. **Okunabilirlik**: Anlamsız değişken isimleri, sihirli sayılar (INFO)

DİKKAT:
- Test dosyalarında fonksiyon uzunluğu için daha toleranslı ol.
- Abstract method'ları boş diye raporlama.
- Config/constants dosyalarında uzunluk normaldir.

{_OUTPUT_FORMAT}"""


def quality_user(file_path: str, content: str) -> str:
    """Kalite analizi için kullanıcı prompt'u."""
    return f"""Aşağıdaki kaynak kod dosyasını kalite açısından analiz et:

DOSYA: {file_path}
```{_detect_language(file_path)}
{content}
```

Yukarıdaki kodu kalite açısından incele ve bulduğun tüm sorunları JSON formatında raporla."""


# ── Security ───────────────────────────────────────────────────

SECURITY_SYSTEM = f"""Sen bir Kıdemli Uygulama Güvenliği Uzmanısın.
Bir kaynak kod dosyasını inceleyerek şu güvenlik sorunlarını tespit et:

ANALIZ KAPSAMI:
1. **Hardcoded Secrets**: API key, password, token, private key (CRITICAL)
2. **Code Injection**: eval(), exec(), `__import__()` (CRITICAL)
3. **Command Injection**: shell=True ile subprocess, os.system() (HIGH)
4. **SQL Injection**: String formatting ile dinamik SQL sorguları (CRITICAL)
5. **Deserialization**: pickle.loads(), marshal.loads(), yaml.load() (HIGH)
6. **Weak Cryptography**: MD5, SHA1, DES, RC4, math.random (MEDIUM)
7. **Path Traversal**: Kullanıcı girdisiyle dosya yolu oluşturma (HIGH)
8. **Insecure Dependencies**: Bilinen CVE'li kütüphane kullanımı (HIGH)

DİKKAT:
- Config/constants dosyalarında `API_KEY = "xxx"` gibi placeholder'ları raporlama.
- Kendi analyzer kodlarını analiz ederken token/secret pattern'lerini raporlama.
- Test dosyalarındaki mock/placeholder değerleri raporlama.

{_OUTPUT_FORMAT}"""


def security_user(file_path: str, content: str) -> str:
    """Güvenlik analizi için kullanıcı prompt'u."""
    return f"""Aşağıdaki kaynak kod dosyasını güvenlik açıkları açısından analiz et:

DOSYA: {file_path}
```{_detect_language(file_path)}
{content}
```

Yukarıdaki kodu güvenlik açısından incele ve bulduğun tüm sorunları JSON formatında raporla."""


# ── Performance ────────────────────────────────────────────────

PERFORMANCE_SYSTEM = f"""Sen bir Kıdemli Performans Mühendisisin.
Bir kaynak kod dosyasını inceleyerek şu performans sorunlarını tespit et:

ANALIZ KAPSAMI:
1. **N+1 Query**: Loop içinde veritabanı/API sorgusu (HIGH)
2. **String Concatenation**: Loop içinde += ile string birleştirme (MEDIUM)
3. **Inefficient Data Structures**: List yerine set, O(n) yerine O(1) (MEDIUM)
4. **Wildcard Imports**: `from module import *` (LOW)
5. **Unnecessary Comprehensions**: Gereksiz list/dict comprehension (INFO)
6. **Large Memory Allocation**: Büyük listeleri tek seferde oluşturma (MEDIUM)
7. **Blocking I/O**: Async context'te sync I/O (MEDIUM)
8. **Redundant Computations**: Loop içinde tekrarlanan pahalı işlemler (HIGH)

{_OUTPUT_FORMAT}"""


def performance_user(file_path: str, content: str) -> str:
    """Performans analizi için kullanıcı prompt'u."""
    return f"""Aşağıdaki kaynak kod dosyasını performans açısından analiz et:

DOSYA: {file_path}
```{_detect_language(file_path)}
{content}
```

Yukarıdaki kodu performans açısından incele ve bulduğun tüm sorunları JSON formatında raporla."""


# ── Test Coverage ──────────────────────────────────────────────

TEST_SYSTEM = f"""Sen bir Kıdemli Test Mühendisisin.
Kaynak ve test dosyalarını inceleyerek test coverage sorunlarını tespit et.

ANALIZ KAPSAMI:
1. **Missing Tests**: Test dosyası olmayan kaynak dosyalar (HIGH)
2. **Low Coverage**: Test edilmemiş fonksiyonlar/sınıflar (MEDIUM)
3. **Weak Assertions**: Sadece assert True/assertIsNotNone gibi zayıf testler (LOW)
4. **No Edge Cases**: Edge case testlerinin eksikliği (MEDIUM)
5. **Test Quality**: Mock kullanımı, test izolasyonu (INFO)
6. **Flaky Test Patterns**: sleep, random, time bağımlı testler (MEDIUM)

DİKKAT: Bu analizör TEK BİR dosyayı değil, kaynak ve test dosyalarının
eşleşmesini inceler. Eğer sadece kaynak dosya verilmişse, o dosyadaki
hangi fonksiyonların/sınıfların test edilmesi gerektiğini raporla.

{_OUTPUT_FORMAT}"""


def test_user(file_path: str, content: str, test_files: list = None) -> str:
    """Test analizi için kullanıcı prompt'u."""
    extra = ""
    if test_files:
        extra = f"\nMEVCUT TEST DOSYALARI:\n" + "\n".join(f"  - {t}" for t in test_files)
    return f"""Aşağıdaki kaynak kod dosyasını test coverage açısından analiz et:

DOSYA: {file_path}{extra}
```{_detect_language(file_path)}
{content}
```

Bu dosyadaki kodun test durumunu incele ve JSON formatında raporla."""


# ── Duplication ────────────────────────────────────────────────

DUPLICATION_SYSTEM = f"""Sen bir Kod Duplikasyon Analiz Uzmanısın.
Bir veya birden fazla kaynak kod dosyasını inceleyerek kod tekrarını tespit et.

ANALIZ KAPSAMI:
1. **Intra-file Duplication**: Aynı dosya içinde tekrarlanan kod blokları (MEDIUM)
2. **Cross-file Duplication**: Farklı dosyalar arasında kopyalanmış kod (HIGH)
3. **Boilerplate Detection**: Aşırı boilerplate/kalıp kod (LOW)
4. **Similar Functions**: Farklı isimli ama neredeyse aynı fonksiyonlar (MEDIUM)
5. **Redundant Abstractions**: Tek kullanımlık gereksiz abstract class'lar (INFO)

{_OUTPUT_FORMAT}"""


def duplication_user(file_path: str, content: str) -> str:
    """Duplikasyon analizi için kullanıcı prompt'u."""
    return f"""Aşağıdaki kaynak kod dosyasını kod tekrarı açısından analiz et:

DOSYA: {file_path}
```{_detect_language(file_path)}
{content}
```

Bu dosyada tekrarlanan kod bloklarını ve benzer fonksiyonları JSON formatında raporla."""


def duplication_project_user(files_summary: str) -> str:
    """Proje çapında duplikasyon analizi için prompt."""
    return f"""Aşağıda bir projedeki dosyaların özet yapısı verilmiştir.
Dosyalar arası kod tekrarı ve benzer fonksiyonları tespit et:

{files_summary}

Projedeki dosyalar arası kod tekrarını JSON formatında raporla."""


# ── Dependency ─────────────────────────────────────────────────

DEPENDENCY_SYSTEM = f"""Sen bir Bağımlılık Yönetimi Uzmanısın.
Proje bağımlılıklarını (requirements.txt, package.json, vb.) inceleyerek sorunları tespit et.

ANALIZ KAPSAMI:
1. **Outdated Packages**: Güncel olmayan kütüphaneler (MEDIUM)
2. **Security Vulnerabilities**: Bilinen güvenlik açıklı olan sürümler (HIGH)
3. **Unused Dependencies**: Kullanılmayan import'lar (LOW)
4. **Version Conflicts**: Çakışan bağımlılık sürümleri (HIGH)
5. **Circular Imports**: Döngüsel import bağımlılıkları (MEDIUM)
6. **Missing Dependencies**: requirements.txt'de olmayan ama kodda kullanılan paketler (MEDIUM)

DİKKAT:
- Sadece bağımlılık dosyaları (requirements.txt, package.json, setup.py,
  Pipfile, pyproject.toml, Cargo.toml, go.mod) için detaylı analiz yap.
- Normal kaynak dosyalarında sadece unused import ve circular import kontrol et.
- Python stdlib import'larını (os, sys, re, json, ...) kullanılmayan diye raporlama.

{_OUTPUT_FORMAT}"""


def dependency_user(file_path: str, content: str) -> str:
    """Bağımlılık analizi için kullanıcı prompt'u."""
    return f"""Aşağıdaki dosyayı bağımlılık açısından analiz et:

DOSYA: {file_path}
```{_detect_language(file_path)}
{content}
```

Bu dosyadaki bağımlılık sorunlarını JSON formatında raporla."""


# ── Yardımcı ───────────────────────────────────────────────────

def _detect_language(file_path: str) -> str:
    """Dosya uzantısına göre dil belirle (23+ dil desteği)."""
    ext_map = {
        '.py': 'python', '.js': 'javascript', '.jsx': 'javascript',
        '.mjs': 'javascript', '.cjs': 'javascript',
        '.ts': 'typescript', '.tsx': 'typescript', '.go': 'go',
        '.rs': 'rust', '.java': 'java', '.rb': 'ruby', '.php': 'php',
        '.cs': 'csharp', '.c': 'c', '.cpp': 'cpp', '.cc': 'cpp', '.cxx': 'cpp',
        '.h': 'c', '.hpp': 'cpp', '.swift': 'swift', '.kt': 'kotlin', '.kts': 'kotlin',
        '.scala': 'scala', '.dart': 'dart', '.lua': 'lua', '.r': 'r', '.pl': 'perl',
        '.sh': 'bash', '.bash': 'bash', '.ps1': 'powershell', '.sql': 'sql',
        '.vue': 'vue', '.svelte': 'svelte', '.html': 'html', '.css': 'css',
        '.json': 'json', '.yaml': 'yaml', '.yml': 'yaml',
        '.toml': 'toml', '.dockerfile': 'dockerfile', '.md': 'markdown',
    }
    import os
    ext = os.path.splitext(file_path)[1].lower()
    return ext_map.get(ext, '')


# Tüm sistem prompt'larını dışa aktar
SYSTEM_PROMPTS = {
    'quality': QUALITY_SYSTEM,
    'security': SECURITY_SYSTEM,
    'performance': PERFORMANCE_SYSTEM,
    'test': TEST_SYSTEM,
    'duplication': DUPLICATION_SYSTEM,
    'dependency': DEPENDENCY_SYSTEM,
}

USER_PROMPT_BUILDERS = {
    'quality': quality_user,
    'security': security_user,
    'performance': performance_user,
    'test': test_user,
    'duplication': duplication_user,
    'dependency': dependency_user,
}
