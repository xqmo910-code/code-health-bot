#!/usr/bin/env python3
"""Test suite — pytest wrapper.

Test fonksiyonları tests/ alt modüllerindedir.
Hem ``python test_all.py`` hem de ``pytest`` ile çalışır.
"""

import os
import subprocess
import sys

# Proje kökünü path'e ekle
PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PROJECT_DIR)


def _run_pytest():
    """pytest ile testleri çalıştır."""
    result = subprocess.run(
        [sys.executable, '-m', 'pytest', 'tests/', '-v', '--tb=short'],
        cwd=PROJECT_DIR,
    )
    return result.returncode


def _collect_tests():
    """Test modüllerinden tüm test_* fonksiyonlarını topla."""
    import inspect
    from tests import (
        test_config, test_scanner, test_analyzers,
        test_reports, test_pipeline, test_engine, test_diff, test_llm,
        test_regressions,
    )

    modules = [
        test_config, test_scanner, test_analyzers,
        test_reports, test_pipeline, test_engine, test_diff, test_llm,
        test_regressions,
    ]

    tests = []
    for mod in modules:
        for name, obj in inspect.getmembers(mod, inspect.isfunction):
            if name.startswith('test_'):
                tests.append((name, obj))

    tests.sort(key=lambda x: x[0])
    return tests


def _run_custom():
    """pytest yüklü değilse özel çalıştırıcıyı kullan."""
    import time as _time
    from datetime import datetime

    results_path = os.path.join(PROJECT_DIR, '.test-results.log')
    test_functions = _collect_tests()

    passed = failed = 0
    errors = []
    test_start = _time.time()

    print(f"\n{'═' * 56}")
    print(f"  🔬  CODE HEALTH BOT — TEST SUITE  ({len(test_functions)} test)")
    print(f"{'═' * 56}\n")

    for name, fn in test_functions:
        try:
            fn()
            print(f"  ✅ {name}")
            passed += 1
        except Exception as e:
            print(f"  ❌ {name}: {e}")
            failed += 1
            errors.append((name, str(e)))

    elapsed = _time.time() - test_start
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    print(f"\n{'═' * 56}")
    print("  📊  SONUÇ")
    print(f"{'═' * 56}")
    print(f"  ✅ Başarılı:  {passed}")
    print(f"  ❌ Başarısız: {failed}")
    print(f"  📏 Toplam:    {passed + failed}")
    print(f"  ⏱️  Süre:     {elapsed:.2f}s")
    print(f"{'═' * 56}")

    lines = [
        "Code Health Bot — Test Sonuçları",
        f"Tarih: {now}",
        f"Süre: {elapsed:.2f}s",
        f"Sonuç: {passed} başarılı, {failed} başarısız "
        f"(toplam {passed + failed})",
    ]
    with open(results_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')

    return 1 if failed > 0 else 0


if __name__ == '__main__':
    # pytest varsa onu kullan, yoksa özel çalıştırıcıyı
    try:
        import pytest  # noqa: F401
        sys.exit(_run_pytest())
    except ImportError:
        sys.exit(_run_custom())
