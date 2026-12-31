"""Git diff desteği."""

import logging
import os
import subprocess
from typing import Optional
from utils.colors import Colors

logger = logging.getLogger('code-health-bot.diff')


def get_changed_files(target_dir: str, ref: str) -> Optional[set]:
    try:
        result = subprocess.run(
            ['git', 'diff', '--name-only', '--diff-filter=ACMR', ref],
            capture_output=True, text=True, timeout=15, cwd=target_dir)
        if result.returncode != 0:
            result = subprocess.run(
                ['git', 'diff', '--name-only', '--diff-filter=ACMR',
                 'HEAD~1', 'HEAD'],
                capture_output=True, text=True, timeout=15, cwd=target_dir)
            if result.returncode != 0:
                logger.warning("Git diff alınamadı: %s", result.stderr.strip())
                print(f"  {Colors.YELLOW}⚠️  Git diff alınamadı: "
                      f"{result.stderr.strip()}{Colors.RESET}")
                return None
        return {os.path.join(target_dir, l.strip())
                for l in result.stdout.strip().splitlines() if l.strip()}
    except FileNotFoundError:
        logger.warning("Git yüklü değil — diff modu devre dışı")
        print(f"  {Colors.YELLOW}⚠️  Git yüklü değil — diff modu devre dışı{Colors.RESET}")
        return None
    except subprocess.TimeoutExpired:
        logger.warning("Git diff zaman aşımı")
        print(f"  {Colors.YELLOW}⚠️  Git diff zaman aşımı{Colors.RESET}")
        return None


def apply_diff_filter(file_contents: dict, changed_files: Optional[set],
                      target_dir: str) -> dict:
    if changed_files is None:
        return file_contents
    original_count = len(file_contents)
    norm_changed = {os.path.normpath(p) for p in changed_files}
    norm_target = os.path.normpath(target_dir)
    filtered = {
        fp: c for fp, c in file_contents.items()
        if os.path.normpath(fp) in norm_changed
        or os.path.normpath(os.path.join(norm_target, fp)) in norm_changed
    }
    skipped = original_count - len(filtered)
    if skipped:
        print(f"{Colors.GREEN}✅ {original_count} dosya bulundu, "
              f"{len(filtered)} dosya okundu ({skipped} değişiklik dışı atlandı){Colors.RESET}")
    else:
        print(f"{Colors.GREEN}✅ {original_count} dosya bulundu, "
              f"{len(filtered)} dosya okundu{Colors.RESET}")
    return filtered
