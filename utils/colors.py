"""Renk desteği ve terminal çıktısı."""

import os
from typing import Any, Dict


class Colors:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    RESET = '\033[0m'

    @classmethod
    def disable(cls):
        for attr in ('RED', 'GREEN', 'YELLOW', 'BLUE', 'MAGENTA',
                      'CYAN', 'WHITE', 'BOLD', 'DIM', 'RESET'):
            setattr(cls, attr, '')


if os.environ.get('NO_COLOR') is not None:
    Colors.disable()


def print_banner(llm: bool = False):
    mode_tag = " [LLM API MODU]" if llm else ""
    print(f"""
{Colors.CYAN}{Colors.BOLD}╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   🔬  CODE HEALTH AGENT BOT  v1.0{mode_tag:<33} ║
║                                                              ║
║   Kapsamlı Kod Sağlık Analiz Sistemi                        ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝{Colors.RESET}
""")


def print_score_bar(score: float, width: int = 20) -> str:
    filled = int(score / 100 * width)
    empty = width - filled
    if score >= 80: color = Colors.GREEN
    elif score >= 60: color = Colors.YELLOW
    elif score >= 40: color = Colors.MAGENTA
    else: color = Colors.RED
    return f"{color}{'█' * filled}{'░' * empty}{Colors.RESET}"


def print_analyzer_result(name: str, score: float,
                          total_issues: int, total_time: float):
    emoji = "🟢" if score >= 80 else "🟡" if score >= 60 else "🟠" if score >= 40 else "🔴"
    print(f"  {emoji} Skor: {score:.1f}/100 | "
          f"Sorunlar: {total_issues} | Süre: {total_time:.2f}s")


def print_summary(results: Dict[str, Any]):
    from utils.metrics import MetricsCalculator
    print(f"\n{'=' * 62}")
    print(f"{Colors.BOLD}{Colors.WHITE}📊  ANALİZ ÖZETİ{Colors.RESET}")
    print(f"{'=' * 62}")
    calculator = MetricsCalculator()
    total_issues = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
    for name, result in results.items():
        score = result.get('score', 0)
        summary = result.get('summary', {})
        bar = print_score_bar(score)
        for sev, count in summary.items():
            total_issues[sev] = total_issues.get(sev, 0) + count
        sev_str = " | ".join(f"{v}" for v in summary.values() if v > 0)
        print(f"\n  {Colors.BOLD}{name}{Colors.RESET}")
        print(f"  {bar}  {score:.1f}/100")
        if sev_str:
            print(f"  {Colors.DIM}Sorunlar: {sev_str}{Colors.RESET}")
    if results:
        scores = {k: v.get('score', 0) for k, v in results.items()}
        overall = calculator.calculate_overall_score(scores)
        grade = calculator.get_health_grade(overall)
        emoji = calculator.get_health_emoji(overall)
    else:
        overall = 0.0
        grade = "N/A"
        emoji = "⚪"
    print(f"\n{'=' * 62}")
    print(f"{emoji} {Colors.BOLD}Genel Skor: {overall:.1f}/100  ({grade}){Colors.RESET}")
    print(f"{'=' * 62}")
    total = sum(total_issues.values())
    if total > 0:
        print(f"\n  🔴 Kritik: {total_issues.get('critical', 0)}")
        print(f"  🟠 Yüksek: {total_issues.get('high', 0)}")
        print(f"  🟡 Orta:   {total_issues.get('medium', 0)}")
        print(f"  🔵 Düşük:  {total_issues.get('low', 0)}")
        print(f"  ⚪ Bilgi:  {total_issues.get('info', 0)}")
        print(f"  📊 Toplam: {total}")
    else:
        print(f"\n  {Colors.GREEN}✅ Hiç sorun bulunamadı!{Colors.RESET}")
    print()
