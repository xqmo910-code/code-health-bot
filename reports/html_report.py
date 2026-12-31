"""HTML rapor oluşturucu."""

import html
import os
from typing import Any, Dict, List
from reports.base_report import BaseReport

_REPORT_CSS = """\
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Oxygen,sans-serif;background:#0d1117;color:#c9d1d9;padding:2rem;line-height:1.6}
.container{max-width:1200px;margin:0 auto}
.header{text-align:center;padding:3rem 2rem;background:linear-gradient(135deg,#161b22 0%,#1f2937 100%);border-radius:16px;border:1px solid #30363d;margin-bottom:2rem}
.header h1{font-size:2rem;color:#f0f6fc;margin-bottom:.5rem}
.header .project-name{color:#8b949e;font-size:1.1rem;margin-bottom:1rem}
.score-circle{display:inline-flex;align-items:center;justify-content:center;width:140px;height:140px;border-radius:50%;font-size:2.5rem;font-weight:700;margin:1rem 0;border:4px solid}
.score-A{border-color:#3fb950;color:#3fb950;background:rgba(63,185,80,.1)}
.score-B{border-color:#58a6ff;color:#58a6ff;background:rgba(88,166,255,.1)}
.score-C{border-color:#d29922;color:#d29922;background:rgba(210,153,34,.1)}
.score-D{border-color:#f0883e;color:#f0883e;background:rgba(240,136,62,.1)}
.score-F{border-color:#f85149;color:#f85149;background:rgba(248,81,73,.1)}
.health-label{font-size:1.3rem;font-weight:600;margin-top:.5rem}
.summary-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:1rem;margin-bottom:2rem}
.summary-card{background:#161b22;border:1px solid #30363d;border-radius:12px;padding:1.5rem;text-align:center}
.summary-card .number{font-size:2rem;font-weight:700}
.summary-card .label{color:#8b949e;font-size:.9rem}
.critical{color:#f85149}.high{color:#f0883e}.medium{color:#d29922}.low{color:#58a6ff}.info{color:#8b949e}
.analyzer-section{background:#161b22;border:1px solid #30363d;border-radius:12px;margin-bottom:1.5rem;overflow:hidden}
.analyzer-header{padding:1.2rem 1.5rem;border-bottom:1px solid #30363d;display:flex;justify-content:space-between;align-items:center}
.analyzer-header h2{font-size:1.2rem;color:#f0f6fc}
.analyzer-score{font-weight:700;font-size:1.1rem;padding:.3rem 1rem;border-radius:20px}
.score-high{background:rgba(63,185,80,.15);color:#3fb950}
.score-mid{background:rgba(210,153,34,.15);color:#d29922}
.score-low{background:rgba(248,81,73,.15);color:#f85149}
.progress-bar{height:6px;background:#21262d;border-radius:3px;margin:0 1.5rem}
.progress-fill{height:100%;border-radius:3px;transition:width .5s}
.issues-list{padding:1rem 1.5rem;max-height:400px;overflow-y:auto}
.issue-item{padding:.8rem 1rem;border-left:3px solid #30363d;margin-bottom:.5rem;border-radius:0 6px 6px 0;background:#0d1117}
.issue-item.severity-critical{border-left-color:#f85149}
.issue-item.severity-high{border-left-color:#f0883e}
.issue-item.severity-medium{border-left-color:#d29922}
.issue-item.severity-low{border-left-color:#58a6ff}
.issue-item.severity-info{border-left-color:#8b949e}
.issue-file{font-size:.8rem;color:#8b949e;font-family:monospace}
.issue-message{font-size:.95rem;margin:.3rem 0}
.issue-suggestion{font-size:.85rem;color:#3fb950;font-style:italic}
.no-issues{color:#3fb950;padding:1rem;text-align:center}
.footer{text-align:center;padding:2rem;color:#484f58;font-size:.85rem}
@media(max-width:768px){body{padding:1rem}.summary-grid{grid-template-columns:repeat(2,1fr)}}"""


class HTMLReport(BaseReport):
    def generate(self, results: Dict[str, Any], output_path: str) -> str:
        overall = self._get_overall_score(results)
        emoji = self._get_health_emoji(overall)
        label = self._get_health_label(overall)
        issue_counts = self._count_total_issues(results)
        content = self._build_page_start(overall, emoji, label)
        content += self._build_summary_cards(issue_counts)
        for analyzer_name, result in results.items():
            content += self._build_analyzer_section(analyzer_name, result)
        content += self._build_page_end()
        os.makedirs(os.path.dirname(output_path) or '.', exist_ok=True)
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(content)
        return output_path

    def _build_page_start(self, overall: float, emoji: str, label: str) -> str:
        score_class = self._get_score_class(overall)
        return f"""<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Code Health Report - {html.escape(self.project_name)}</title>
    <style>{_REPORT_CSS}</style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>{emoji} Code Health Report</h1>
            <div class="project-name">📁 {html.escape(self.project_name)}</div>
            <div class="score-circle {score_class}">{overall:.0f}</div>
            <div class="health-label">{emoji} {label}</div>
            <div style="color:#8b949e;margin-top:.5rem;">📅 {self.timestamp}</div>
        </div>"""

    def _build_page_end(self) -> str:
        return f"""
        <div class="footer">
            <p>Code Health Agent Bot v1.0 | {self.timestamp}</p>
        </div>
    </div>
</body></html>"""

    def _build_summary_cards(self, issue_counts: Dict[str, int]) -> str:
        cards = [
            (issue_counts['critical'], 'critical', '🔴 Kritik'),
            (issue_counts['high'], 'high', '🟠 Yüksek'),
            (issue_counts['medium'], 'medium', '🟡 Orta'),
            (issue_counts['low'], 'low', '🔵 Düşük'),
            (issue_counts['info'], 'info', '⚪ Bilgi')]
        total = sum(issue_counts.values())
        html_cards = '        <div class="summary-grid">\n'
        for count, css_class, label in cards:
            html_cards += (
                f'            <div class="summary-card">\n'
                f'                <div class="number {css_class}">{count}</div>\n'
                f'                <div class="label">{label}</div>\n'
                f'            </div>\n')
        html_cards += (
            f'            <div class="summary-card">\n'
            f'                <div class="number" style="color:#58a6ff;">{total}</div>\n'
            f'                <div class="label">📊 Toplam</div>\n'
            f'            </div>\n        </div>\n')
        return html_cards

    def _build_analyzer_section(self, analyzer_name: str,
                                result: Dict[str, Any]) -> str:
        score = result.get('score', 100)
        issues = result.get('issues', [])
        files_analyzed = result.get('files_analyzed', 0)
        score_class = ('score-high' if score >= 70
                       else 'score-mid' if score >= 50 else 'score-low')
        fill_color = ('#3fb950' if score >= 70
                      else '#d29922' if score >= 50 else '#f85149')
        section = f"""
        <div class="analyzer-section">
            <div class="analyzer-header">
                <h2>{html.escape(analyzer_name)}</h2>
                <div>
                    <span style="color:#8b949e;margin-right:1rem;">{files_analyzed} dosya</span>
                    <span class="analyzer-score {score_class}">{score:.0f}/100</span>
                </div>
            </div>
            <div class="progress-bar">
                <div class="progress-fill" style="width:{score}%;background:{fill_color};"></div>
            </div>"""
        section += self._build_issues_list(issues)
        section += '        </div>\n'
        return section

    def _build_issues_list(self, issues: List[Dict]) -> str:
        if not issues:
            return '            <div class="no-issues">✅ Sorun bulunamadı!</div>\n'
        result = '            <div class="issues-list">\n'
        for issue in issues[:50]:
            result += self._build_issue_item(issue)
        if len(issues) > 50:
            result += (f'                <div style="text-align:center;padding:1rem;'
                       f'color:#8b949e;">... ve {len(issues) - 50} sorun daha</div>\n')
        result += '            </div>\n'
        return result

    def _build_issue_item(self, issue: Dict) -> str:
        sev = issue.get('severity', 'low')
        file_info = html.escape(str(issue.get('file', '')))
        line = issue.get('line', 0)
        message = html.escape(issue.get('message', ''))
        suggestion = html.escape(issue.get('suggestion', ''))
        code = html.escape(issue.get('snippet', ''))
        item = (
            f'                <div class="issue-item severity-{sev}">\n'
            f'                    <div class="issue-file">{file_info}:{line}</div>\n'
            f'                    <div class="issue-message">{message}</div>\n')
        if code:
            item += (f'                    <div style="font-family:monospace;font-size:.8rem;'
                     f'color:#8b949e;margin-top:.3rem;"><code>{code[:120]}</code></div>\n')
        if suggestion:
            item += f'                    <div class="issue-suggestion">💡 {suggestion}</div>\n'
        item += '                </div>\n'
        return item

    @staticmethod
    def _get_score_class(score: float) -> str:
        if score < 50: return "score-F"
        elif score < 60: return "score-D"
        elif score < 70: return "score-C"
        elif score < 80: return "score-B"
        return "score-A"
