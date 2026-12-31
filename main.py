#!/usr/bin/env python3
"""Code Health Agent Bot — CLI giriş noktası."""

import argparse
import logging
import os
import sys
import time

# Proje kökünü yerel importlardan önce ekle (Linux & Windows, her dizinden çalıştırılabilir)
_PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

# Windows cp1252 ve ASCII locale Linux ortamlarında emoji/Türkçe çıktı güvenliği
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

from config import (
    AnalysisConfig,
    apply_config_file,
    auto_load_config,
    load_config_file,
)

logger = logging.getLogger('code-health-bot')


def _load_dotenv() -> None:
    """Proje kökündeki .env dosyasını (varsa ve ortamda tanımlı değilse) yükle."""
    env_path = os.path.join(_PROJECT_ROOT, '.env')
    if not os.path.isfile(env_path):
        return
    try:
        with open(env_path, encoding='utf-8-sig') as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith('#') or '=' not in line:
                    continue
                key, _, val = line.partition('=')
                key = key.strip()
                val = val.strip().strip('"').strip("'")
                low_val = val.lower()
                if any(tok in low_val for tok in ('your-', 'your_', 'change-me', 'change_me')):
                    continue
                if key and key not in os.environ:
                    os.environ[key] = val
    except OSError:
        pass


def _setup_windows_terminal():
    """Windows CMD/PowerShell'de ANSI escape code'larını etkinleştir."""
    if sys.platform == 'win32':
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
        except Exception:
            pass
        try:
            import colorama
            colorama.init()
        except ImportError:
            pass


_setup_windows_terminal()
_load_dotenv()


def _build_parser() -> argparse.ArgumentParser:
    """Argparse parser'ı oluştur."""
    parser = argparse.ArgumentParser(
        description='Code Health Agent Bot - Kapsamlı Kod Sağlık Analizi',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Örnekler:\n"
               "  python main.py /path/to/project\n"
               "  python main.py /path/to/project --analyzers quality,security\n"
               "  python main.py /path/to/project --format html,json,sarif\n"
               "  python main.py /path/to/project --diff HEAD~1\n"
               "  python main.py /path/to/project --config my-rules.json\n"
               "  python main.py /path/to/project --llm\n"
               "  python main.py /path/to/project --llm --llm-provider openai --llm-model gpt-4o\n"
               "  python main.py /path/to/project --llm --llm-provider ollama --llm-model llama3.1"
    )

    parser.add_argument('target', nargs='?', default='.',
                        help='Analiz edilecek dizin (varsayılan: mevcut dizin)')
    parser.add_argument('--analyzers', '-a',
                        default='quality,security,performance,test,duplication,dependency',
                        help='Çalıştırılacak analizler (virgülle ayrılmış)')
    parser.add_argument('--format', '-f', default='html',
                        help='Rapor formatı: html, json, sarif (virgülle ayrılmış)')
    parser.add_argument('--extensions', '-e', default=None,
                        help='Dosya uzantıları (virgülle ayrılmış)')
    parser.add_argument('--output', '-o', default='./reports',
                        help='Rapor çıkış dizini')
    parser.add_argument('--config', '-c', default=None,
                        help='Yapılandırma dosyası (JSON/YAML/TOML)')
    parser.add_argument('--compare-with', default=None, metavar='FILE',
                        help='Önceki tarama sonucuyla karşılaştır (JSON)')
    parser.add_argument('--diff', default=None, metavar='REF',
                        help='Sadece değişen dosyaları analiz et (git ref, ör: HEAD~1)')
    parser.add_argument('--fail-on', default=None, metavar='SEV',
                        choices=['critical', 'high', 'medium', 'low'],
                        help='Belirtilen seviyede sorun varsa exit 1 (CI için)')
    parser.add_argument('--parallel', '-p', type=int, default=0,
                        help='Eşzamanlı analiz thread sayısı (0=sıralı)')
    parser.add_argument('--llm', action='store_true',
                        help='LLM/API tabanlı analiz kullan (statik yerine)')
    parser.add_argument('--llm-provider', default=None,
                        choices=['openai', 'anthropic', 'google', 'groq',
                                 'deepseek', 'openrouter', 'ollama', 'custom'],
                        help='LLM sağlayıcı (varsayılan: LLM_PROVIDER env)')
    parser.add_argument('--llm-model', default=None,
                        help='LLM model adı (varsayılan: LLM_MODEL env)')
    parser.add_argument('--llm-api-key', default=None,
                        help='LLM API anahtarı (varsayılan: LLM_API_KEY env)')
    parser.add_argument('--llm-api-base', default=None,
                        help='LLM API endpoint (varsayılan: LLM_API_BASE env)')
    parser.add_argument('--no-color', action='store_true',
                        help='Renkli çıktıyı devre dışı bırak')
    parser.add_argument('--quiet', '-q', action='store_true',
                        help='Sessiz mod (sadece sonuç)')
    parser.add_argument('--verbose', '-v', action='store_true',
                        help='Ayrıntılı çıktı (hata ayıklama bilgileri)')

    return parser


def _validate_target(target: str) -> str:
    """Hedef dizini doğrula ve normalize et."""
    from utils.colors import Colors

    target = os.path.abspath(target)
    if not os.path.isdir(target):
        raise SystemExit(f"❌ Geçersiz dizin: {target}")

    real_target = os.path.realpath(target)
    if os.path.islink(target) and real_target != target:
        print(f"{Colors.YELLOW}⚠️  Dizin bir symlink: {target} → {real_target}{Colors.RESET}")

    return real_target


def _apply_cli_overrides(config: AnalysisConfig, args) -> AnalysisConfig:
    """CLI argümanlarıyla varsayılan değerleri override et."""
    if args.extensions:
        config.extensions = [e.strip() for e in args.extensions.split(',') if e.strip()]
    if args.diff:
        config.diff_ref = args.diff
    if args.fail_on:
        config.fail_on = args.fail_on
    if args.parallel:
        config.parallel = args.parallel
    # LLM override'ları
    if args.llm:
        config.use_llm = True
    if args.llm_provider:
        config.llm_provider = args.llm_provider
    if args.llm_model:
        config.llm_model = args.llm_model
    if args.llm_api_key:
        config.llm_api_key = args.llm_api_key
    if args.llm_api_base:
        config.llm_api_base = args.llm_api_base
    return config


def _load_config(args) -> AnalysisConfig:
    """Argümanlardan yapılandırma oluştur."""
    from utils.colors import Colors

    real_target = _validate_target(args.target)

    config = AnalysisConfig(
        target_directory=real_target,
        active_analyzers=[a.strip() for a in args.analyzers.split(',') if a.strip()],
        report_format=args.format,
        output_directory=args.output,
    )

    config = _apply_cli_overrides(config, args)

    # --config: özel yapılandırma dosyası
    if args.config:
        try:
            data = load_config_file(args.config)
            config = apply_config_file(config, data)
            print(f"{Colors.GREEN}✅ Yapılandırma yüklendi: {args.config}{Colors.RESET}")
        except (FileNotFoundError, ImportError, ValueError) as e:
            raise SystemExit(f"❌ Yapılandırma hatası: {e}") from e

    # Otomatik yapılandırma (.codehealth.json / .codehealth.yml)
    auto_path = auto_load_config(real_target)
    if auto_path and not args.config:
        try:
            data = load_config_file(auto_path)
            config = apply_config_file(config, data)
            if not args.quiet:
                print(f"{Colors.GREEN}✅ Otomatik yapılandırma: "
                      f"{os.path.basename(auto_path)}{Colors.RESET}")
        except Exception:
            pass

    return config


def _setup_logging(verbose: bool) -> None:
    """Logging yapılandırmasını ayarla."""
    log_level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=log_level,
        format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
        datefmt='%H:%M:%S',
    )


def _handle_ci_exit(results: dict, config: AnalysisConfig) -> None:
    """CI/CD çıkış kodunu yönet (fail_on veya kritik kontrolü)."""
    from engine import should_fail
    from utils.colors import Colors

    if config.fail_on:
        if should_fail(results, config.fail_on):
            print(f"\n{Colors.RED}❌ CI KALITE KAPISI: "
                  f"{config.fail_on.upper()} ve üzeri sorunlar "
                  f"tespit edildi{Colors.RESET}")
            sys.exit(1)


def _calc_weighted_score(results: dict) -> dict:
    """Tarama sonuçlarından ağırlıklı skor özetini hesapla."""
    weights = {'Quality': 0.25, 'Security': 0.30, 'Performance': 0.15,
               'Test Coverage': 0.15, 'Duplication': 0.10, 'Dependencies': 0.05}
    analyzers = {}
    total_issues = 0
    breakdown = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
    for name, data in results.items():
        analyzers[name] = data.get('score', 0)
        for issue in data.get('issues', []):
            total_issues += 1
            sev = issue.get('severity', 'low')
            breakdown[sev] = breakdown.get(sev, 0) + 1
    overall = sum(analyzers.get(n, 100) * w for n, w in weights.items())
    return {'overall_score': round(overall, 1), 'overall': round(overall, 1),
            'total_issues': total_issues, 'breakdown': breakdown,
            'analyzers': analyzers}


def _save_scan_result(results: dict, output_dir: str) -> str:
    """Tarama sonucunu .last-scan.json'a kaydet."""
    import json as _json
    scan_path = os.path.join(output_dir, '.last-scan.json')
    scan_data = _calc_weighted_score(results)
    os.makedirs(os.path.dirname(scan_path) or '.', exist_ok=True)
    with open(scan_path, 'w', encoding='utf-8') as f:
        _json.dump(scan_data, f, indent=2, ensure_ascii=False)
    return scan_path


def _load_previous_scan(path: str):
    """Önceki tarama sonucunu JSON'dan yükle."""
    import json as _json
    from utils.colors import Colors
    try:
        with open(path, encoding='utf-8') as f:
            return _json.load(f)
    except (FileNotFoundError, _json.JSONDecodeError) as e:
        print(f"\n  {Colors.YELLOW}⚠️  Önceki tarama okunamadı: {e}{Colors.RESET}")
        return None


def _print_trend_arrow(name: str, prev: float, cur: float) -> None:
    """Tek bir trend satırını yazdır."""
    from utils.colors import Colors
    diff = cur - prev
    arrow = '↑' if diff > 0 else ('↓' if diff < 0 else '→')
    color = Colors.GREEN if diff > 0 else (Colors.RED if diff < 0 else Colors.DIM)
    print(f"  {name:18s} {prev:5.1f} → {cur:5.1f} "
          f"({color}{arrow} {abs(diff):+.1f}{Colors.RESET})")


def _print_trend_issues(prev: int, cur: int) -> None:
    """Sorun sayısı karşılaştırmasını yazdır."""
    from utils.colors import Colors
    diff = cur - prev
    arrow = '↓' if diff < 0 else ('↑' if diff > 0 else '→')
    color = Colors.GREEN if diff < 0 else (Colors.RED if diff > 0 else Colors.DIM)
    print(f"  Toplam Sorun: {prev} → {cur} "
          f"({color}{arrow} {abs(diff)}{Colors.RESET})")


def _show_trend(current_results: dict, previous_path: str) -> None:
    """Önceki tarama ile karşılaştırma göster."""
    prev = _load_previous_scan(previous_path)
    if prev is None:
        return
    cur = _calc_weighted_score(current_results)
    print(f"\n{'═' * 56}")
    print(f"  📈  TREND KARŞILAŞTIRMASI")
    print(f"{'═' * 56}")
    _print_trend_arrow('Genel Skor', prev.get('overall_score', 0), cur['overall'])
    _print_trend_issues(prev.get('total_issues', 0), cur['total_issues'])
    print()
    for name in ['Quality', 'Security', 'Performance', 'Test Coverage',
                 'Duplication', 'Dependencies']:
        _print_trend_arrow(name, prev.get('analyzers', {}).get(name, 0),
                           cur['analyzers'].get(name, 0))
    print(f"{'═' * 56}")


def main():
    """Ana fonksiyon."""
    from engine import generate_reports, run_analysis, should_fail
    from utils.colors import Colors, print_banner, print_summary

    parser = _build_parser()
    args = parser.parse_args()

    if args.no_color or os.environ.get('NO_COLOR') is not None:
        Colors.disable()

    _setup_logging(args.verbose)
    config = _load_config(args)

    if not args.quiet:
        print_banner(llm=config.use_llm)

    # Analiz çalıştır
    total_start = time.time()
    results = run_analysis(config.target_directory, config)

    if not args.quiet:
        print_summary(results)

    project_name = os.path.basename(os.path.abspath(config.target_directory))
    generate_reports(results, config, project_name)

    total_time = time.time() - total_start
    print(f"\n{Colors.DIM}⏱️  Toplam süre: {total_time:.2f}s{Colors.RESET}")

    # Sonucu kaydet
    scan_path = _save_scan_result(results, config.output_directory)
    if not args.quiet:
        print(f"{Colors.DIM}💾 Sonuç kaydedildi: {scan_path}{Colors.RESET}")

    # Karşılaştırma
    if args.compare_with:
        _show_trend(results, args.compare_with)

    _handle_ci_exit(results, config)


if __name__ == '__main__':
    main()
