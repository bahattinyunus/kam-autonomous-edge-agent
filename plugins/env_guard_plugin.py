import importlib.util
import os
import platform
import shutil
import sys
from typing import Any, Dict, List

PLUGIN_META = {
    "name": "env_guard",
    "description": "Çalışma ortamı sağlığını, kritik Python bağımlılıklarını, disk boş alanını ve hassas ortam değişkeni güvenliğini (maskeli) denetler.",
    "version": "1.0.0",
    "parameters": {},
}

_SENSITIVE_KEYWORDS = ("KEY", "TOKEN", "SECRET", "PASS", "AUTH", "CREDENTIAL")
_KEY_MODULES = ("psutil", "PyQt6", "numpy", "torch", "pytest")


def run(args: Dict[str, Any]) -> Dict[str, Any]:
    _ = args
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    try:
        usage = shutil.disk_usage(repo_root)
        disk_info = {
            "total_gb": round(usage.total / (1024 ** 3), 2),
            "free_gb": round(usage.free / (1024 ** 3), 2),
            "used_pct": round((usage.used / max(1, usage.total)) * 100.0, 2),
        }
    except OSError as exc:
        disk_info = {"error": str(exc)}

    modules = {
        mod: importlib.util.find_spec(mod) is not None
        for mod in _KEY_MODULES
    }

    redacted_sensitive_vars: List[str] = []
    for key in sorted(os.environ.keys()):
        ku = key.upper()
        if any(tok in ku for tok in _SENSITIVE_KEYWORDS):
            val = os.environ.get(key, "")
            redacted_sensitive_vars.append(f"{key}={'<SET:' + str(len(val)) + ' chars>' if val else '<EMPTY>'}")

    return {
        "status": "success",
        "python_version": sys.version.split()[0],
        "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "cwd": os.getcwd(),
        "disk": disk_info,
        "modules": modules,
        "sensitive_env_vars_redacted": redacted_sensitive_vars[:20],
        "sensitive_env_count": len(redacted_sensitive_vars),
    }
