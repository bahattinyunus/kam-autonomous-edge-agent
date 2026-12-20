import os
import subprocess
import sys
from typing import Any, Dict, List

PLUGIN_META = {
    "name": "git_sentinel",
    "description": "Çalışma alanındaki Git deposunun dal (branch), kirli dosya sayısı, son commit geçmişi ve değişiklik özetini güvenli biçimde denetler.",
    "version": "1.0.0",
    "parameters": {
        "max_commits": "Gösterilecek son commit sayısı (varsayılan: 5, maks: 20)",
    },
}

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if sys.platform == "win32" else 0


def _run_git(args: List[str], cwd: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=8,
        creationflags=_CREATE_NO_WINDOW,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git exited with {proc.returncode}")
    return proc.stdout.strip()


def run(args: Dict[str, Any]) -> Dict[str, Any]:
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    try:
        max_commits = max(1, min(20, int((args or {}).get("max_commits", 5))))
    except (ValueError, TypeError):
        max_commits = 5

    try:
        branch = _run_git(["rev-parse", "--abbrev-ref", "HEAD"], repo_root)
        status_raw = _run_git(["status", "--porcelain"], repo_root)
        status_lines = [ln for ln in status_raw.splitlines() if ln.strip()]
        log_raw = _run_git(["log", f"-n{max_commits}", "--pretty=format:%h|%ad|%s", "--date=short"], repo_root)
        commits = []
        for line in log_raw.splitlines():
            parts = line.split("|", 2)
            if len(parts) == 3:
                commits.append({"hash": parts[0], "date": parts[1], "subject": parts[2]})
        return {
            "status": "success",
            "repo_root": repo_root,
            "branch": branch,
            "clean": len(status_lines) == 0,
            "changed_files_count": len(status_lines),
            "changed_files_preview": status_lines[:20],
            "recent_commits": commits,
        }
    except Exception as exc:
        return {
            "status": "error",
            "repo_root": repo_root,
            "error": str(exc),
        }
