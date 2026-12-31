"""FileScanner testleri."""


def test_scanner_scan():
    from config import AnalysisConfig
    from utils.file_scanner import FileScanner
    scanner = FileScanner(AnalysisConfig())
    files = scanner.scan('.')
    assert len(files) >= 10, f"Expected >=10 files, got {len(files)}"
    # Hassas dosyalar olmamalı
    for f in files:
        assert '.git/' not in f, f".git file leaked: {f}"


def test_scanner_read():
    from config import AnalysisConfig
    from utils.file_scanner import FileScanner
    scanner = FileScanner(AnalysisConfig())
    files = scanner.scan('.')
    content = scanner.read_file(files[0])
    assert content is not None
    assert len(content) > 0


def test_scanner_nonexistent():
    from config import AnalysisConfig
    from utils.file_scanner import FileScanner
    scanner = FileScanner(AnalysisConfig())
    try:
        scanner.scan('/nonexistent/path/xyz')
        raise AssertionError("Should have raised")
    except FileNotFoundError:
        pass
