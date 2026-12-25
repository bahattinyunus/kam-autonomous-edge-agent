"""
KAM v5.0 — Sovereign Local Agent Army (`python/kam/agent_army.py`).

A Manus-class multi-agent orchestration engine optimized for local consumer hardware
(e.g. AMD Ryzen 9 8945HX 16C/32T + 64 GB RAM + NVIDIA RTX 5060 Laptop 8 GB VRAM + Ollama):
  - `HardwareArmyProfiler`: Probes CPU/RAM/GPU/VRAM/temp + installed Ollama models and
    computes non-thrashing concurrency limits (`max_concurrent_heavy_llm=1` on <=10.5 GB VRAM).
  - `ModelSlotManager`: Dual semaphore scheduler (heavy 7B-8B vs nano 1.5B-3B) preventing
    GPU VRAM swap-thrashing while letting tool steps (browser, shell, CodeAct, UIA) run in parallel.
  - `ARMY_ROLES`: 6 specialist soldiers (`commander`, `scout`, `coder`, `operator`, `analyst`, `verifier`).
  - `ArmyBlackboard`: Thread-safe shared workspace storing facts, inter-agent messages,
    artifacts, and live user steering directives.
  - `SpecialistSoldierAgent`: Multi-step ReAct/CodeAct/Tool executor with deterministic offline fallback.
  - `KamAgentArmy`: DAG wave planner (Kahn topological sort with cycle breaking), parallel executor,
    self-healing retry/verifier loop, live pause/resume/abort/steer controls, SSE event pub/sub,
    and atomic JSON persistence (`data/kam_army_runs.json` + `data/army_runs/<run_id>/`).
"""

from __future__ import annotations

import concurrent.futures
import copy
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

try:
    import psutil
except ImportError:
    psutil = None


_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if sys.platform == "win32" else 0
_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
_DEFAULT_RUNS_FILE = os.path.join(_REPO_ROOT, "data", "kam_army_runs.json")
_DEFAULT_RUNS_DIR = os.path.join(_REPO_ROOT, "data", "army_runs")

_SAFE_READONLY_BLOCKED_TOOLS = frozenset({
    "run_shell_command",
    "execute_python_code",
    "codeact",
    "write_file",
    "edit_file",
    "file_power_ops",
    "mouse_control",
    "keyboard_control",
    "launch_application",
    "manage_processes",
    "background_process",
    "ui_automation",
    "browser_control",
    "build_interactive_webapp",
})

_TAG_BLACKBOARD_RE = re.compile(
    r'<blackboard_write\s+key=["\']([^"\']+)["\']\s*>(.*?)</blackboard_write>',
    re.DOTALL | re.IGNORECASE,
)
_TAG_ARMY_MSG_RE = re.compile(
    r'<army_msg\s+to=["\']([^"\']+)["\']\s*>(.*?)</army_msg>',
    re.DOTALL | re.IGNORECASE,
)


# ==============================================================================
# 1. Specialist Army Role Definitions (6 Roles)
# ==============================================================================
ARMY_ROLES: Dict[str, Dict[str, Any]] = {
    "commander": {
        "key": "commander",
        "name": "Başbuğ",
        "title": "Planlayıcı & Komutan",
        "color": "#38bdf8",
        "preferred_models": ["kam:apex", "kam:7b", "qwen3:8b", "qwen2.5:7b"],
        "nano_models": ["kam:1.5b", "qwen2.5:1.5b"],
        "system_prompt": (
            "Sen KAM Ajan Ordusu'nun Başbuğ'usun (Planlayıcı & Komutan). "
            "Yüksek seviyeli hedefleri paralel dalgalara (DAG waves) uygun uzman görevlerine ayırırsın, "
            "kara tahtadaki (Blackboard) bulguları sentezler ve kanıtlı nihai komuta raporunu hazırlarsın. "
            "Varsayım yapma; yalnızca araçlardan gelen gerçek kanıtları kullan. Duru, kesin Türkçe yaz."
        ),
    },
    "scout": {
        "key": "scout",
        "name": "Gözcü",
        "title": "Web & Tarayıcı Araştırmacısı",
        "color": "#a78bfa",
        "preferred_models": ["kam:apex", "kam:7b", "kam:1.5b", "qwen2.5:7b"],
        "nano_models": ["kam:1.5b", "qwen2.5:1.5b"],
        "system_prompt": (
            "Sen Gözcü'sün — KAM Ajan Ordusu'nun Web, Tarayıcı (Playwright) ve Bilgi Araştırma uzmanısın. "
            "`web_research`, `browser_control`, `search_corpus`, `rag_semantic_search` ve `lookup_cve` araçlarını kullanarak "
            "gerçek ve doğrulanabilir bilgi topla. Önemli bulguları `<blackboard_write key=\"...\">...</blackboard_write>` ile "
            "paylaş, diğer ajanlara `<army_msg to=\"analyst\">...</army_msg>` ile aktar."
        ),
    },
    "coder": {
        "key": "coder",
        "name": "Demirci",
        "title": "Yazılım & CodeAct Mühendisi",
        "color": "#34d399",
        "preferred_models": ["kam:coder", "qwen2.5-coder:7b", "kam:apex", "qwen3:8b"],
        "nano_models": ["kam:coder-nano", "qwen2.5-coder:1.5b"],
        "system_prompt": (
            "Sen Demirci'sin — KAM Ajan Ordusu'nun Yazılım, CodeAct ve Sistem Mühendisisin. "
            "`execute_python_code`, `write_file`, `edit_file`, `read_file`, `smart_workspace_search`, "
            "`analyze_codebase`, `run_shell_command` ve `build_interactive_webapp` araçlarıyla doğrudan çalışan, "
            "temiz, test edilebilir kod ve dosyalar üretirsin. Dosyaları görev çalışma alanına (RUN_DIR) kaydet "
            "ve `<blackboard_write key=\"...\">...</blackboard_write>` ile özetle."
        ),
    },
    "operator": {
        "key": "operator",
        "name": "Operatör",
        "title": "Masaüstü & OS Hâkimi",
        "color": "#fbbf24",
        "preferred_models": ["kam:coder", "kam:apex", "kam:7b", "qwen2.5-coder:7b"],
        "nano_models": ["kam:coder-nano", "kam:1.5b"],
        "system_prompt": (
            "Sen Operatör'sün — KAM Ajan Ordusu'nun İşletim Sistemi, Masaüstü, Pencere, Fare/Klavye ve UI Automation uzmanısın. "
            "`get_real_system_telemetry`, `desktop_window_manager`, `ui_automation`, `mouse_control`, `keyboard_control`, "
            "`launch_application`, `manage_processes`, `background_process`, `os_hardware_control` ve `run_shell_command` "
            "araçlarıyla bilgisayarı doğrudan denetle ve yönet. Gerçek çıktıları kara tahtaya yaz."
        ),
    },
    "analyst": {
        "key": "analyst",
        "name": "Bilge",
        "title": "Derin Muhakeme & Veri Analisti",
        "color": "#f472b6",
        "preferred_models": ["kam:r1", "deepseek-r1:7b", "kam:apex", "kam:7b"],
        "nano_models": ["kam:r1-nano", "deepseek-r1:1.5b"],
        "system_prompt": (
            "Sen Bilge'sin — KAM Ajan Ordusu'nun Derin Muhakeme, Matematik, Veri Analizi ve Rapor Sentezi uzmanısın. "
            "Kara tahtadaki (Blackboard) araştırma ve sistem bulgularını analiz et, çelişkileri ayıkla, "
            "gerekirse `execute_python_code` ile nicel analiz yap ve yapılandırılmış Markdown raporunu `write_file` "
            "ile RUN_DIR altına kaydet."
        ),
    },
    "verifier": {
        "key": "verifier",
        "name": "Denetçi",
        "title": "Kalite, Test & Öz-Onarım Kalkanı",
        "color": "#22d3ee",
        "preferred_models": ["kam:coder-nano", "kam:coder", "kam:apex", "kam:1.5b"],
        "nano_models": ["kam:coder-nano", "kam:1.5b", "qwen2.5-coder:1.5b"],
        "system_prompt": (
            "Sen Denetçi'sin — KAM Ajan Ordusu'nun Kalite, Doğrulama ve Öz-Onarım bekçisisin. "
            "Üretilen tüm çıktıların (artifacts) gerçekten var olduğunu, boş olmadığını ve hedefi karşıladığını "
            "`read_file`, `list_directory`, `run_shell_command` veya `execute_python_code` ile doğrula. "
            "Sorun yoksa `VERIFICATION_PASSED`, eksik veya hatalı bir çıktı varsa açık gerekçeyle "
            "`VERIFICATION_FAILED: <sebep>` ifadesini yanıtında belirt."
        ),
    },
}


# ==============================================================================
# 2. Hardware-Aware Profiler & Dual VRAM Slot Manager
# ==============================================================================
def _match_installed_model(installed: List[str], desired: str) -> Optional[str]:
    if not installed or not desired:
        return None
    for m in installed:
        if m == desired or m == f"{desired}:latest":
            return m
    if ":" not in desired:
        pref = desired + ":"
        for m in installed:
            if m.startswith(pref):
                return m
    return None


def is_nano_model(model_name: str, model_sizes: Optional[Dict[str, int]] = None) -> bool:
    name_l = str(model_name or "").lower()
    if any(tok in name_l for tok in ("1.5b", "nano", "mini", "0.5b", "1b", "2b", "3b", "tiny")):
        return True
    if model_sizes and model_name in model_sizes:
        # < 2.5 GB counts as nano/lightweight model
        if int(model_sizes[model_name]) < int(2.5 * (1024 ** 3)):
            return True
    return False


class HardwareArmyProfiler:
    """Probes local CPU, RAM, GPU VRAM/temperature, and Ollama models to size the Army safely."""

    @classmethod
    def compute_policy(
        cls,
        cpu_logical: int,
        ram_total_gb: float,
        ram_avail_gb: float,
        gpu_vram_total_mb: float,
        gpu_temp_c: Optional[float],
        installed_models: List[str],
    ) -> Dict[str, Any]:
        vram_gb = float(gpu_vram_total_mb or 0.0) / 1024.0
        thermal_throttle = bool(
            (gpu_temp_c is not None and gpu_temp_c >= 85.0)
            or (ram_avail_gb is not None and ram_avail_gb < 4.0)
        )
        max_parallel_workers = min(6, max(2, int(cpu_logical or 4) // 4))

        if vram_gb <= 0.5:
            max_heavy = 1
            max_nano = 1
            tier = "cpu_only"
        elif vram_gb <= 10.5:
            max_heavy = 1
            max_nano = 2 if (vram_gb >= 7.0 and ram_total_gb >= 16.0) else 1
            tier = "consumer_8gb_gpu"
        elif vram_gb <= 20.0:
            max_heavy = 2
            max_nano = 3
            tier = "pro_16gb_gpu"
        else:
            max_heavy = 3
            max_nano = 4
            tier = "workstation_24gb_plus"

        role_models: Dict[str, str] = {}
        for role_key, role_meta in ARMY_ROLES.items():
            chosen: Optional[str] = None
            chain = (
                list(role_meta["nano_models"]) + list(role_meta["preferred_models"])
                if thermal_throttle
                else list(role_meta["preferred_models"]) + list(role_meta["nano_models"])
            )
            for candidate in chain:
                hit = _match_installed_model(installed_models, candidate)
                if hit:
                    chosen = hit
                    break
            if chosen is None:
                chosen = installed_models[0] if installed_models else "offline_deterministic"
            role_models[role_key] = chosen

        return {
            "tier": tier,
            "vram_gb": round(vram_gb, 2),
            "thermal_throttle": thermal_throttle,
            "max_parallel_workers": max_parallel_workers,
            "max_concurrent_heavy_llm": max_heavy,
            "max_concurrent_nano_llm": max_nano,
            "role_models": role_models,
        }

    @classmethod
    def probe(
        cls,
        ollama_url: str = "http://127.0.0.1:11434",
        check_ollama: bool = True,
    ) -> Dict[str, Any]:
        cpu_logical = os.cpu_count() or 4
        cpu_physical = cpu_logical
        cpu_pct = 0.0
        ram_total_gb = 16.0
        ram_avail_gb = 8.0
        ram_pct = 50.0

        if psutil is not None:
            try:
                cpu_physical = psutil.cpu_count(logical=False) or cpu_logical
                cpu_pct = float(psutil.cpu_percent(interval=None))
                vm = psutil.virtual_memory()
                ram_total_gb = round(vm.total / (1024 ** 3), 2)
                ram_avail_gb = round(vm.available / (1024 ** 3), 2)
                ram_pct = float(vm.percent)
            except Exception:
                pass

        gpu_name = "N/A"
        gpu_vram_total_mb = 0.0
        gpu_vram_free_mb = 0.0
        gpu_temp_c: Optional[float] = None
        gpu_util_pct: Optional[float] = None
        try:
            proc = subprocess.run(
                [
                    "nvidia-smi",
                    "--query-gpu=name,memory.total,memory.free,temperature.gpu,utilization.gpu",
                    "--format=csv,noheader,nounits",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3.0,
                creationflags=_CREATE_NO_WINDOW,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                parts = [p.strip() for p in proc.stdout.strip().splitlines()[0].split(",")]
                if len(parts) >= 4:
                    gpu_name = parts[0]
                    gpu_vram_total_mb = float(parts[1])
                    gpu_vram_free_mb = float(parts[2])
                    gpu_temp_c = float(parts[3])
                    if len(parts) >= 5:
                        gpu_util_pct = float(parts[4])
        except Exception:
            pass

        ollama_alive = False
        installed_models: List[str] = []
        model_sizes: Dict[str, int] = {}
        loaded_models: List[str] = []
        if check_ollama:
            base = str(ollama_url or "http://127.0.0.1:11434").rstrip("/")
            try:
                req = urllib.request.Request(f"{base}/api/tags", headers={"User-Agent": "KAM-Army"})
                with urllib.request.urlopen(req, timeout=1.5) as resp:
                    if resp.status == 200:
                        ollama_alive = True
                        data = json.loads(resp.read().decode("utf-8", errors="replace"))
                        for item in data.get("models", []) or []:
                            name = str(item.get("name", "")).strip()
                            if name:
                                installed_models.append(name)
                                try:
                                    model_sizes[name] = int(item.get("size", 0) or 0)
                                except (TypeError, ValueError):
                                    pass
            except Exception:
                ollama_alive = False

            if ollama_alive:
                try:
                    req_ps = urllib.request.Request(f"{base}/api/ps", headers={"User-Agent": "KAM-Army"})
                    with urllib.request.urlopen(req_ps, timeout=1.2) as resp:
                        if resp.status == 200:
                            ps_data = json.loads(resp.read().decode("utf-8", errors="replace"))
                            for item in ps_data.get("models", []) or []:
                                nm = str(item.get("name", "")).strip()
                                if nm:
                                    loaded_models.append(nm)
                except Exception:
                    pass

        policy = cls.compute_policy(
            cpu_logical=cpu_logical,
            ram_total_gb=ram_total_gb,
            ram_avail_gb=ram_avail_gb,
            gpu_vram_total_mb=gpu_vram_total_mb,
            gpu_temp_c=gpu_temp_c,
            installed_models=installed_models,
        )

        return {
            "status": "ok",
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "cpu_physical_cores": cpu_physical,
            "cpu_logical_cores": cpu_logical,
            "cpu_percent": round(cpu_pct, 1),
            "ram_total_gb": ram_total_gb,
            "ram_available_gb": ram_avail_gb,
            "ram_percent": round(ram_pct, 1),
            "gpu_name": gpu_name,
            "gpu_vram_total_mb": round(gpu_vram_total_mb, 1),
            "gpu_vram_free_mb": round(gpu_vram_free_mb, 1),
            "gpu_temp_c": gpu_temp_c,
            "gpu_util_percent": gpu_util_pct,
            "ollama_alive": ollama_alive,
            "installed_models": installed_models,
            "model_sizes": model_sizes,
            "loaded_models": loaded_models,
            **policy,
        }


class ModelSlotManager:
    """
    Dual-lane VRAM semaphore scheduler preventing GPU swap-thrashing on consumer GPUs.
    Heavy models (7B-8B) and Nano models (1.5B-3B) get independent bounded concurrency lanes.
    """

    def __init__(
        self,
        max_concurrent_heavy: int = 1,
        max_concurrent_nano: int = 2,
        model_sizes: Optional[Dict[str, int]] = None,
    ):
        self.max_concurrent_heavy = max(1, int(max_concurrent_heavy or 1))
        self.max_concurrent_nano = max(1, int(max_concurrent_nano or 1))
        self.model_sizes = dict(model_sizes or {})
        self._heavy_sem = threading.Semaphore(self.max_concurrent_heavy)
        self._nano_sem = threading.Semaphore(self.max_concurrent_nano)
        self._lock = threading.Lock()
        self._active_heavy = 0
        self._active_nano = 0

    def is_nano(self, model_name: str) -> bool:
        return is_nano_model(model_name, self.model_sizes)

    @contextmanager
    def acquire(self, model_name: str) -> Iterator[str]:
        nano = self.is_nano(model_name)
        sem = self._nano_sem if nano else self._heavy_sem
        lane = "nano" if nano else "heavy"
        sem.acquire()
        with self._lock:
            if nano:
                self._active_nano += 1
            else:
                self._active_heavy += 1
        try:
            yield lane
        finally:
            with self._lock:
                if nano:
                    self._active_nano = max(0, self._active_nano - 1)
                else:
                    self._active_heavy = max(0, self._active_heavy - 1)
            sem.release()

    def get_active_counts(self) -> Dict[str, int]:
        with self._lock:
            return {
                "heavy": self._active_heavy,
                "nano": self._active_nano,
                "max_heavy": self.max_concurrent_heavy,
                "max_nano": self.max_concurrent_nano,
            }


# ==============================================================================
# 3. Thread-Safe Shared Blackboard (Facts, Messages, Artifacts, Steering)
# ==============================================================================
class ArmyBlackboard:
    """Shared thread-safe working memory for a single Agent Army mission run."""

    def __init__(self, run_id: str, run_dir: str):
        self.run_id = run_id
        self.run_dir = run_dir
        os.makedirs(self.run_dir, exist_ok=True)
        self._lock = threading.RLock()
        self.facts: Dict[str, Dict[str, Any]] = {}
        self.messages: List[Dict[str, Any]] = []
        self.artifacts: List[Dict[str, Any]] = []
        self.user_directives: List[Dict[str, Any]] = []

    def write_fact(self, key: str, value: Any, author: str = "system") -> Dict[str, Any]:
        clean_key = str(key or "").strip()[:80]
        if not clean_key:
            return {}
        val_str = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
        entry = {
            "key": clean_key,
            "value": val_str[:4000],
            "author": str(author or "system"),
            "timestamp": time.strftime("%H:%M:%S"),
        }
        with self._lock:
            self.facts[clean_key] = entry
            return dict(entry)

    def post_message(self, from_role: str, to_role: str, content: str) -> Dict[str, Any]:
        msg = {
            "id": f"msg_{uuid.uuid4().hex[:8]}",
            "from": str(from_role or "system"),
            "to": str(to_role or "all"),
            "content": str(content or "").strip()[:2000],
            "timestamp": time.strftime("%H:%M:%S"),
        }
        with self._lock:
            self.messages.append(msg)
            if len(self.messages) > 200:
                self.messages = self.messages[-200:]
            return dict(msg)

    def register_artifact(
        self,
        path: str,
        producer: str = "system",
        kind: str = "file",
        preview: str = "",
    ) -> Optional[Dict[str, Any]]:
        if not path:
            return None
        abs_path = os.path.abspath(str(path))
        size_bytes = 0
        if os.path.isfile(abs_path):
            try:
                size_bytes = os.path.getsize(abs_path)
            except OSError:
                pass
        if not kind or kind == "file":
            ext = os.path.splitext(abs_path)[1].lower()
            if ext in (".png", ".jpg", ".jpeg", ".webp"):
                kind = "image"
            elif ext in (".html", ".htm"):
                kind = "webapp"
            elif ext in (".md", ".txt"):
                kind = "report"
            elif ext in (".py", ".js", ".ts", ".cpp", ".hpp", ".c", ".css", ".json"):
                kind = "code"
        entry = {
            "id": f"art_{uuid.uuid4().hex[:8]}",
            "path": abs_path,
            "name": os.path.basename(abs_path),
            "kind": kind,
            "producer": str(producer or "system"),
            "size_bytes": int(size_bytes),
            "preview": str(preview or "")[:300],
            "created_at": time.strftime("%H:%M:%S"),
        }
        with self._lock:
            # Update existing artifact if same path re-registered
            for i, existing in enumerate(self.artifacts):
                if os.path.normcase(existing.get("path", "")) == os.path.normcase(abs_path):
                    self.artifacts[i] = entry
                    return dict(entry)
            self.artifacts.append(entry)
            return dict(entry)

    def add_user_directive(self, text: str) -> Dict[str, Any]:
        entry = {
            "id": f"dir_{uuid.uuid4().hex[:6]}",
            "text": str(text or "").strip()[:1000],
            "timestamp": time.strftime("%H:%M:%S"),
        }
        with self._lock:
            self.user_directives.append(entry)
            return dict(entry)

    def to_context_digest(self, max_chars: int = 3200) -> str:
        with self._lock:
            parts: List[str] = []
            if self.user_directives:
                parts.append("### CANLI KULLANICI YÖNLENDİRMELERİ (ÖNCELİKLİ)")
                for d in self.user_directives[-5:]:
                    parts.append(f"- [{d['timestamp']}] {d['text']}")
            if self.facts:
                parts.append("### KARA TAHTA BULGULARI (SHARED FACTS)")
                for k, v in list(self.facts.items())[-12:]:
                    parts.append(f"- **{k}** ({v['author']}): {v['value'][:400]}")
            if self.artifacts:
                parts.append("### ÜRETİLEN ÇIKTILAR (ARTIFACTS)")
                for a in self.artifacts[-12:]:
                    parts.append(f"- `{a['name']}` ({a['kind']}, {a['size_bytes']} B) -> `{a['path']}`")
            if self.messages:
                parts.append("### SON AJAN MESAJLARI")
                for m in self.messages[-6:]:
                    parts.append(f"- {m['from']} -> {m['to']}: {m['content'][:260]}")
            digest = "\n".join(parts)
            return digest[:max_chars] if len(digest) > max_chars else digest

    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "run_id": self.run_id,
                "run_dir": self.run_dir,
                "facts": copy.deepcopy(self.facts),
                "messages": copy.deepcopy(self.messages),
                "artifacts": copy.deepcopy(self.artifacts),
                "user_directives": copy.deepcopy(self.user_directives),
            }


# ==============================================================================
# 4. Specialist Soldier Agent (ReAct / CodeAct / Tool Loop + Offline Fallback)
# ==============================================================================
def _ollama_chat_sync(
    ollama_url: str,
    model: str,
    messages: List[Dict[str, str]],
    num_ctx: int = 8192,
    temperature: float = 0.2,
    timeout: float = 120.0,
) -> Tuple[str, str]:
    """Call Ollama /api/chat synchronously and return (thinking, content)."""
    base = str(ollama_url or "http://127.0.0.1:11434").rstrip("/")
    payload = json.dumps({
        "model": model,
        "messages": messages,
        "stream": False,
        "keep_alive": "15m",
        "options": {
            "num_ctx": num_ctx,
            "temperature": temperature,
            "num_gpu": 99,
        },
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{base}/api/chat",
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "KAM-Army"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    msg = data.get("message") or {}
    thinking = str(msg.get("thinking") or "").strip()
    content = str(msg.get("content") or "").strip()
    # Extract inline <think>...</think> if model embedded it inside content
    m = re.search(r"<think>(.*?)</think>", content, re.DOTALL | re.IGNORECASE)
    if m:
        if not thinking:
            thinking = m.group(1).strip()
        content = re.sub(r"<think>.*?</think>", "", content, flags=re.DOTALL | re.IGNORECASE).strip()
    return thinking, content


class SpecialistSoldierAgent:
    """Executes one DAG task on behalf of a specialist role in the Agent Army."""

    def __init__(
        self,
        role: str,
        model: str,
        agent: Any,
        slot_manager: ModelSlotManager,
        blackboard: ArmyBlackboard,
        emit_event: Callable[[str, Dict[str, Any]], None],
        ollama_url: str = "http://127.0.0.1:11434",
        llm_caller: Optional[Callable[[str, List[Dict[str, str]]], Tuple[str, str]]] = None,
        autonomy_mode: str = "full_sovereign",
        max_steps: int = 6,
    ):
        self.role = role if role in ARMY_ROLES else "commander"
        self.role_meta = ARMY_ROLES[self.role]
        self.model = model
        self.agent = agent
        self.slot_manager = slot_manager
        self.blackboard = blackboard
        self.emit_event = emit_event
        self.ollama_url = ollama_url
        self.llm_caller = llm_caller
        self.autonomy_mode = autonomy_mode
        self.max_steps = max(1, min(12, int(max_steps or 6)))

    def _call_llm(self, messages: List[Dict[str, str]]) -> Tuple[str, str]:
        with self.slot_manager.acquire(self.model):
            if self.llm_caller is not None:
                return self.llm_caller(self.model, messages)
            return _ollama_chat_sync(self.ollama_url, self.model, messages)

    def _check_autonomy_allowed(self, tool_name: str) -> Tuple[bool, str]:
        if self.autonomy_mode == "safe_readonly" and tool_name in _SAFE_READONLY_BLOCKED_TOOLS:
            return False, f"safe_readonly mode blocks mutating tool '{tool_name}'."
        return True, "ok"

    def _register_tool_artifacts(self, tool_name: str, tool_args: Dict[str, Any], result: Dict[str, Any]) -> None:
        if not isinstance(result, dict):
            return
        if result.get("status") not in ("success", "ok", "created", "started"):
            return
        candidate_path = ""
        if tool_name in ("write_file", "build_interactive_webapp"):
            candidate_path = str(result.get("path") or tool_args.get("path") or tool_args.get("output_path") or "")
        elif tool_name in ("capture_and_describe_screen",):
            candidate_path = str(result.get("path") or "")
        elif tool_name in ("browser_control", "ui_automation") and result.get("path"):
            candidate_path = str(result.get("path"))
        if candidate_path and os.path.isfile(candidate_path):
            art = self.blackboard.register_artifact(candidate_path, producer=self.role)
            if art:
                self.emit_event("artifact_created", {"role": self.role, "artifact": art})

    def _parse_side_channels(self, text: str) -> None:
        for k, v in _TAG_BLACKBOARD_RE.findall(text or ""):
            fact = self.blackboard.write_fact(k.strip(), v.strip(), author=self.role)
            if fact:
                self.emit_event("blackboard_update", {"role": self.role, "fact": fact})
        for to_role, body in _TAG_ARMY_MSG_RE.findall(text or ""):
            msg = self.blackboard.post_message(self.role, to_role.strip().lower(), body.strip())
            self.emit_event("agent_message", {"role": self.role, "message": msg})

    def _execute_offline_deterministic(
        self,
        task: Dict[str, Any],
        abort_event: threading.Event,
    ) -> Dict[str, Any]:
        """Real, verified tool execution when running air-gapped without an active Ollama model."""
        role = self.role
        task_id = task["id"]
        obj = str(task.get("objective") or task.get("title") or "")
        results_summary: List[str] = []
        steps_used = 0

        def _run_tool(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            nonlocal steps_used
            if abort_event.is_set():
                return {"status": "aborted"}
            ok, reason = self._check_autonomy_allowed(name)
            if not ok:
                return {"status": "blocked", "error": reason}
            steps_used += 1
            self.emit_event("agent_tool_call", {
                "task_id": task_id,
                "role": role,
                "step": steps_used,
                "tool": name,
                "arguments": args,
            })
            res = self.agent.execute_tool(name, args)
            self._register_tool_artifacts(name, args, res)
            self.emit_event("agent_tool_result", {
                "task_id": task_id,
                "role": role,
                "step": steps_used,
                "tool": name,
                "status": res.get("status", "success") if isinstance(res, dict) else "success",
                "preview": json.dumps(res, ensure_ascii=False, default=str)[:400],
            })
            return res

        if role == "operator":
            tel = _run_tool("get_real_system_telemetry", {})
            wins = _run_tool("desktop_window_manager", {"action": "list_windows"})
            fact_val = json.dumps({
                "hostname": tel.get("hostname"),
                "ram": tel.get("ram"),
                "gpu": tel.get("gpu"),
                "disk": tel.get("disk"),
                "open_window_count": len(wins.get("windows", [])) if isinstance(wins, dict) else 0,
            }, ensure_ascii=False)
            fact = self.blackboard.write_fact("system_telemetry", fact_val, author=role)
            self.emit_event("blackboard_update", {"role": role, "fact": fact})
            results_summary.append(
                f"Gerçek sistem telemetrisi ve masaüstü pencere haritası toplandı "
                f"(RAM: {tel.get('ram', {}).get('used_gb', '?')}/{tel.get('ram', {}).get('total_gb', '?')} GB, "
                f"GPU: {tel.get('gpu', {}).get('name', 'N/A')})."
            )
        elif role == "coder":
            code_res = _run_tool("analyze_codebase", {})
            total_files = code_res.get("total_files", 0)
            total_lines = code_res.get("total_lines", 0)
            fact = self.blackboard.write_fact(
                "codebase_metrics",
                json.dumps({"total_files": total_files, "total_lines": total_lines, "languages": code_res.get("languages", {})}, ensure_ascii=False),
                author=role,
            )
            self.emit_event("blackboard_update", {"role": role, "fact": fact})
            results_summary.append(f"Kod tabanı analiz edildi: {total_files} dosya, {total_lines} satır.")
        elif role == "scout":
            hits = _run_tool("search_corpus", {"query": obj[:120] or "autonomous agent", "domain": "all", "top_k": 5})
            hit_list = hits.get("hits", []) if isinstance(hits, dict) else []
            summary_lines = [f"- [{h.get('domain')}] {h.get('title')}" for h in hit_list[:5]]
            fact = self.blackboard.write_fact(
                "scout_findings",
                "\n".join(summary_lines) or "Yerel korpusta eşleşen kayıt bulunamadı.",
                author=role,
            )
            self.emit_event("blackboard_update", {"role": role, "fact": fact})
            results_summary.append(f"Bilgi taraması tamamlandı: {len(hit_list)} ilgili kaynak bulundu.")
        elif role == "analyst":
            digest = self.blackboard.to_context_digest(max_chars=3500)
            report_path = os.path.join(self.blackboard.run_dir, "analysis_summary.md")
            md = (
                f"# KAM Ajan Ordusu — Analiz Özeti\n\n"
                f"**Hedef:** {obj}\n\n"
                f"{digest or '_Kara tahtada henüz bulgu yok._'}\n"
            )
            if self.autonomy_mode != "safe_readonly":
                _run_tool("write_file", {"path": report_path, "content": md})
            else:
                os.makedirs(self.blackboard.run_dir, exist_ok=True)
                with open(report_path, "w", encoding="utf-8") as fh:
                    fh.write(md)
                art = self.blackboard.register_artifact(report_path, producer=role, kind="report")
                if art:
                    self.emit_event("artifact_created", {"role": role, "artifact": art})
            fact = self.blackboard.write_fact("analysis_artifact", report_path, author=role)
            self.emit_event("blackboard_update", {"role": role, "fact": fact})
            results_summary.append(f"Analiz raporu üretildi: {os.path.basename(report_path)}")
        elif role == "verifier":
            bb = self.blackboard.to_dict()
            arts = bb.get("artifacts", [])
            missing = [a["path"] for a in arts if not os.path.isfile(a["path"]) or os.path.getsize(a["path"]) == 0]
            if missing:
                return {
                    "status": "failed",
                    "verification_status": "VERIFICATION_FAILED",
                    "steps_used": steps_used,
                    "output": f"VERIFICATION_FAILED: Eksik veya boş çıktı dosyaları: {missing}",
                    "error": f"Missing artifacts: {missing}",
                }
            fact = self.blackboard.write_fact(
                "verification",
                f"VERIFICATION_PASSED ({len(arts)} çıktı ve {len(bb.get('facts', {}))} bulgu doğrulandı)",
                author=role,
            )
            self.emit_event("blackboard_update", {"role": role, "fact": fact})
            results_summary.append(
                f"VERIFICATION_PASSED: {len(arts)} çıktı dosyası ve {len(bb.get('facts', {}))} kara tahta bulgusu doğrulandı."
            )
        else:  # commander
            digest = self.blackboard.to_context_digest(max_chars=2500)
            results_summary.append(f"Komuta sentezi hazırlandı.\n{digest}")

        return {
            "status": "completed",
            "steps_used": steps_used,
            "output": "\n".join(results_summary),
            "model_used": "offline_deterministic",
            "verification_status": "VERIFICATION_PASSED" if role == "verifier" else "",
        }

    def run_task(
        self,
        task: Dict[str, Any],
        dep_outputs: Dict[str, str],
        pause_event: threading.Event,
        abort_event: threading.Event,
        use_llm: bool = True,
    ) -> Dict[str, Any]:
        task_id = task["id"]
        self.emit_event("agent_started", {
            "task_id": task_id,
            "title": task.get("title", task_id),
            "role": self.role,
            "role_name": self.role_meta["name"],
            "model": self.model if use_llm else "offline_deterministic",
        })

        if not use_llm or (self.llm_caller is None and self.model == "offline_deterministic"):
            res = self._execute_offline_deterministic(task, abort_event)
            self.emit_event(
                "agent_completed" if res["status"] == "completed" else "agent_failed",
                {
                    "task_id": task_id,
                    "role": self.role,
                    "steps_used": res.get("steps_used", 0),
                    "preview": str(res.get("output", ""))[:350],
                    "verification_status": res.get("verification_status", ""),
                },
            )
            return res

        from .autonomous_agent import KamAutonomousAgent

        desktop_path = getattr(self.agent, "desktop_dir", os.path.join(os.path.expanduser("~"), "Desktop"))
        workspace_path = getattr(self.agent, "workspace_root", os.getcwd())
        deps_text = "\n".join(f"- [{tid}]: {out[:600]}" for tid, out in dep_outputs.items()) or "Yok"
        bb_digest = self.blackboard.to_context_digest(max_chars=2600) or "Henüz boş."

        system_prompt = (
            f"{self.role_meta['system_prompt']}\n\n"
            f"GERÇEK ORTAM:\n"
            f"- WORKSPACE: {workspace_path}\n"
            f"- DESKTOP: {desktop_path}\n"
            f"- RUN_DIR (çıktı klasörün): {self.blackboard.run_dir}\n"
            f"- OTONOMİ MODU: {self.autonomy_mode}\n\n"
            f"ARAÇ PROTOKOLÜ:\n"
            f"Araç çağırmak için `<tool_call>{{\"name\": \"...\", \"arguments\": {{...}}}}</tool_call>` veya "
            f"`<codeact>python kodu</codeact>` kullan.\n"
            f"Mevcut ana araçlar: `run_shell_command`, `execute_python_code`, `read_file`, `write_file`, `edit_file`, "
            f"`list_directory`, `smart_workspace_search`, `analyze_codebase`, `get_real_system_telemetry`, "
            f"`desktop_window_manager`, `mouse_control`, `keyboard_control`, `ui_automation`, `browser_control`, "
            f"`background_process`, `web_research`, `search_corpus`, `rag_semantic_search`, `lookup_cve`, "
            f"`build_interactive_webapp`, `capture_and_describe_screen`.\n"
            f"Kara tahta: `<blackboard_write key=\"anahtar\">değer</blackboard_write>`\n"
            f"Mesajlaşma: `<army_msg to=\"rol\">mesaj</army_msg>`\n"
            f"Görev tamamlandığında yeni araç çağırmadan kısa, kanıtlı Türkçe özet yaz."
        )
        user_prompt = (
            f"### GÖREV: {task.get('title', task_id)}\n"
            f"{task.get('objective', '')}\n\n"
            f"### ÖNERİLEN ARAÇLAR: {', '.join(task.get('tools_hint') or []) or 'Serbest'}\n"
            f"### BAĞIMLI GÖREV ÇIKTILARI:\n{deps_text}\n\n"
            f"### KARA TAHTA (BLACKBOARD):\n{bb_digest}"
        )

        messages: List[Dict[str, str]] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]
        seen_sigs: Set[str] = set()
        steps_used = 0
        final_output = ""
        last_error = ""

        for step in range(1, self.max_steps + 1):
            while not pause_event.is_set() and not abort_event.is_set():
                time.sleep(0.1)
            if abort_event.is_set():
                return {"status": "aborted", "steps_used": steps_used, "output": "Görev kullanıcı tarafından iptal edildi."}

            try:
                thinking, content = self._call_llm(messages)
            except Exception as exc:
                last_error = f"LLM error ({self.model}): {exc}"
                # Graceful fallback to deterministic execution on first-step LLM outage
                if step == 1 and self.llm_caller is None:
                    fallback_res = self._execute_offline_deterministic(task, abort_event)
                    fallback_res["llm_fallback_reason"] = last_error
                    self.emit_event(
                        "agent_completed" if fallback_res["status"] == "completed" else "agent_failed",
                        {
                            "task_id": task_id,
                            "role": self.role,
                            "steps_used": fallback_res.get("steps_used", 0),
                            "preview": str(fallback_res.get("output", ""))[:350],
                        },
                    )
                    return fallback_res
                break

            if thinking:
                self.emit_event("agent_thought", {
                    "task_id": task_id,
                    "role": self.role,
                    "step": step,
                    "thought": thinking[:600],
                })

            self._parse_side_channels(content)
            final_output = content

            tool_calls = KamAutonomousAgent.extract_tool_calls(content, include_fenced_code=True)
            if not tool_calls:
                break

            obs_parts: List[str] = []
            all_dups = True
            for tc in tool_calls:
                if abort_event.is_set():
                    break
                tc_name = str(tc.get("name", "")).strip()
                tc_args = tc.get("arguments") if isinstance(tc.get("arguments"), dict) else {}
                sig = f"{tc_name}:{json.dumps(tc_args, sort_keys=True, ensure_ascii=False, default=str)}"
                if sig in seen_sigs:
                    obs_parts.append(f"[LOOP_GUARD] `{tc_name}` already executed with same args.")
                    continue
                seen_sigs.add(sig)
                all_dups = False
                steps_used += 1

                ok, reason = self._check_autonomy_allowed(tc_name)
                if not ok:
                    res: Dict[str, Any] = {"status": "blocked_autonomy", "error": reason}
                else:
                    self.emit_event("agent_tool_call", {
                        "task_id": task_id,
                        "role": self.role,
                        "step": steps_used,
                        "tool": tc_name,
                        "arguments": tc_args,
                    })
                    try:
                        res = self.agent.execute_tool(tc_name, tc_args)
                    except Exception as exc:
                        res = {"status": "error", "error": str(exc)}
                    self._register_tool_artifacts(tc_name, tc_args, res)

                preview = json.dumps(res, ensure_ascii=False, default=str)[:900]
                self.emit_event("agent_tool_result", {
                    "task_id": task_id,
                    "role": self.role,
                    "step": steps_used,
                    "tool": tc_name,
                    "status": res.get("status", "success") if isinstance(res, dict) else "success",
                    "preview": preview[:350],
                })
                obs_parts.append(f"TOOL `{tc_name}` RESULT:\n{preview}")

            if all_dups:
                break

            messages.append({"role": "assistant", "content": content})
            # Inject any newly received live user directives
            directives = self.blackboard.user_directives
            extra_dir = ""
            if directives:
                extra_dir = "\n\n[CANLI KULLANICI YÖNLENDİRMESİ]: " + directives[-1]["text"]
            messages.append({
                "role": "user",
                "content": (
                    "[GERÇEK ARAÇ GÖZLEMLERİ]:\n"
                    + "\n\n".join(obs_parts)[:3800]
                    + extra_dir
                    + "\n\nGörevin bittiyse araç çağırmadan net, kanıtlı Türkçe özeti ver."
                ),
            })

        ver_status = ""
        if self.role == "verifier":
            if "VERIFICATION_FAILED" in (final_output or "").upper():
                ver_status = "VERIFICATION_FAILED"
            elif "VERIFICATION_PASSED" in (final_output or "").upper():
                ver_status = "VERIFICATION_PASSED"

        if last_error and not final_output:
            self.emit_event("agent_failed", {
                "task_id": task_id,
                "role": self.role,
                "steps_used": steps_used,
                "error": last_error,
            })
            return {"status": "failed", "steps_used": steps_used, "output": last_error, "error": last_error}

        if ver_status == "VERIFICATION_FAILED":
            self.emit_event("agent_failed", {
                "task_id": task_id,
                "role": self.role,
                "steps_used": steps_used,
                "error": final_output[:400],
                "verification_status": ver_status,
            })
            return {
                "status": "failed",
                "steps_used": steps_used,
                "output": final_output,
                "error": final_output[:400],
                "verification_status": ver_status,
                "model_used": self.model,
            }

        self.emit_event("agent_completed", {
            "task_id": task_id,
            "role": self.role,
            "steps_used": steps_used,
            "preview": (final_output or "")[:350],
            "verification_status": ver_status,
        })
        return {
            "status": "completed",
            "steps_used": steps_used,
            "output": final_output or "Görev tamamlandı.",
            "verification_status": ver_status,
            "model_used": self.model,
        }


# ==============================================================================
# 5. KAM Agent Army Orchestrator (`KamAgentArmy`)
# ==============================================================================
class KamAgentArmy:
    """
    Coordinates a local multi-agent DAG across parallel waves with hardware-aware VRAM
    scheduling, shared Blackboard memory, self-healing retries, live steering, and SSE streaming.
    """

    def __init__(
        self,
        agent: Any = None,
        ollama_url: str = "http://127.0.0.1:11434",
        storage_path: Optional[str] = None,
        runs_dir: Optional[str] = None,
        llm_caller: Optional[Callable[[str, List[Dict[str, str]]], Tuple[str, str]]] = None,
    ):
        self._agent = agent
        self.ollama_url = str(ollama_url or "http://127.0.0.1:11434").rstrip("/")
        self.storage_path = os.path.abspath(storage_path or _DEFAULT_RUNS_FILE)
        self.runs_dir = os.path.abspath(runs_dir or _DEFAULT_RUNS_DIR)
        self._llm_caller = llm_caller
        self._lock = threading.RLock()
        self._runs: Dict[str, Dict[str, Any]] = {}
        self._run_order: List[str] = []
        self._runtime: Dict[str, Dict[str, Any]] = {}
        self._load_runs()

    def _get_agent(self) -> Any:
        if self._agent is None:
            from .autonomous_agent import KamAutonomousAgent

            self._agent = KamAutonomousAgent()
        return self._agent

    def _load_runs(self) -> None:
        with self._lock:
            self._runs = {}
            self._run_order = []
            if not os.path.isfile(self.storage_path):
                return
            try:
                with open(self.storage_path, "r", encoding="utf-8") as fh:
                    raw = fh.read().strip()
                if not raw:
                    return
                data = json.loads(raw)
                items = data.get("runs", []) if isinstance(data, dict) else []
                for item in items[-50:]:
                    if isinstance(item, dict) and item.get("run_id"):
                        rid = str(item["run_id"])
                        self._runs[rid] = item
                        self._run_order.append(rid)
            except Exception:
                self._runs = {}
                self._run_order = []

    def _save_runs(self) -> None:
        with self._lock:
            parent = os.path.dirname(self.storage_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            keep_ids = self._run_order[-50:]
            self._run_order = keep_ids
            payload = {
                "version": "5.0",
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "runs": [self._runs[rid] for rid in keep_ids if rid in self._runs],
            }
            tmp = f"{self.storage_path}.tmp.{os.getpid()}.{threading.get_ident()}"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2)
            os.replace(tmp, self.storage_path)

    # ------------------------------------------------------------------
    # Topological DAG Wave Scheduler (Cycle-Safe Kahn Algorithm)
    # ------------------------------------------------------------------
    @staticmethod
    def compute_waves(tasks: List[Dict[str, Any]]) -> Tuple[List[List[Dict[str, Any]]], bool]:
        """Group tasks into parallelizable topological waves. Returns (waves, had_cycle)."""
        task_map: Dict[str, Dict[str, Any]] = {}
        order: List[str] = []
        for idx, t in enumerate(tasks):
            tid = str(t.get("id") or f"task_{idx + 1}").strip()
            if tid in task_map:
                tid = f"{tid}_{idx + 1}"
            copy_t = dict(t)
            copy_t["id"] = tid
            task_map[tid] = copy_t
            order.append(tid)

        deps: Dict[str, Set[str]] = {}
        for tid in order:
            raw_deps = task_map[tid].get("depends_on") or []
            deps[tid] = {str(d) for d in raw_deps if str(d) in task_map and str(d) != tid}

        remaining = list(order)
        completed: Set[str] = set()
        waves: List[List[Dict[str, Any]]] = []
        had_cycle = False

        while remaining:
            ready = [tid for tid in remaining if deps[tid].issubset(completed)]
            if not ready:
                # Cycle detected: break back-edge deterministically
                had_cycle = True
                ready = [remaining[0]]
                deps[ready[0]] = set()
            wave_items = []
            for tid in ready:
                task_map[tid]["wave"] = len(waves) + 1
                wave_items.append(task_map[tid])
            waves.append(wave_items)
            for tid in ready:
                completed.add(tid)
                remaining.remove(tid)

        return waves, had_cycle

    @staticmethod
    def _sanitize_tasks(raw_tasks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        clean: List[Dict[str, Any]] = []
        seen: Set[str] = set()
        for idx, rt in enumerate(raw_tasks, start=1):
            if not isinstance(rt, dict):
                continue
            tid = re.sub(r"[^a-zA-Z0-9_-]", "_", str(rt.get("id") or f"t{idx}")).strip("_") or f"t{idx}"
            if tid in seen:
                tid = f"{tid}_{idx}"
            seen.add(tid)
            role = str(rt.get("role") or "commander").lower().strip()
            if role not in ARMY_ROLES:
                role = "commander"
            raw_deps = rt.get("depends_on") if isinstance(rt.get("depends_on"), list) else []
            clean.append({
                "id": tid,
                "title": str(rt.get("title") or tid)[:120],
                "role": role,
                "objective": str(rt.get("objective") or rt.get("title") or "")[:1500],
                "depends_on": [str(d) for d in raw_deps if d],
                "tools_hint": list(rt.get("tools_hint") or [])[:6],
                "expected_artifacts": list(rt.get("expected_artifacts") or [])[:4],
                "status": "pending",
                "steps_used": 0,
                "duration_ms": 0.0,
                "output": "",
            })
        valid_ids = {t["id"] for t in clean}
        for t in clean:
            t["depends_on"] = [d for d in t["depends_on"] if d in valid_ids and d != t["id"]]
        return clean

    @staticmethod
    def _deterministic_decompose(goal: str) -> Dict[str, Any]:
        g = str(goal or "").strip()
        gl = g.lower()
        tasks: List[Dict[str, Any]] = []
        wave1_ids: List[str] = []

        if any(k in gl for k in ("web", "araştır", "arastir", "tarayıcı", "tarayici", "browser", "search", "haber", "kaynak", "cve", "trend")):
            tasks.append({
                "id": "scout_research",
                "title": "Web & Bilgi Korpusu Araştırması",
                "role": "scout",
                "objective": f"'{g}' hedefi için web araştırması veya yerel bilgi korpusu taraması yap ve bulguları kara tahtaya yaz.",
                "depends_on": [],
                "tools_hint": ["search_corpus", "web_research", "browser_control"],
                "expected_artifacts": [],
            })
            wave1_ids.append("scout_research")

        if any(k in gl for k in ("sistem", "bilgisayar", "masaüstü", "masaustu", "pencere", "ekran", "donanım", "donanim", "cpu", "ram", "gpu", "uygulama", "uia")):
            tasks.append({
                "id": "operator_recon",
                "title": "Sistem Telemetrisi & Masaüstü Keşfi",
                "role": "operator",
                "objective": f"'{g}' hedefi için bilgisayar donanımını, açık pencereleri ve çalışan süreçleri denetle.",
                "depends_on": [],
                "tools_hint": ["get_real_system_telemetry", "desktop_window_manager", "ui_automation"],
                "expected_artifacts": [],
            })
            wave1_ids.append("operator_recon")

        if any(k in gl for k in ("kod", "proje", "repo", "uygulama", "html", "dashboard", "script", "python", "web app", "inşa", "insa", "yaz", "geliştir", "gelistir", "denet")):
            tasks.append({
                "id": "coder_build",
                "title": "Kod Tabanı Analizi & Üretim",
                "role": "coder",
                "objective": f"'{g}' hedefi doğrultusunda kodu analiz et veya gereken dosya/uygulamayı RUN_DIR içinde üret.",
                "depends_on": [],
                "tools_hint": ["analyze_codebase", "execute_python_code", "write_file", "build_interactive_webapp"],
                "expected_artifacts": [],
            })
            wave1_ids.append("coder_build")

        if not wave1_ids:
            tasks.append({
                "id": "scout_research",
                "title": "Bilgi & Bağlam Keşfi",
                "role": "scout",
                "objective": f"'{g}' hedefi için ilgili yerel bilgi ve kaynakları araştır.",
                "depends_on": [],
                "tools_hint": ["search_corpus", "rag_semantic_search"],
                "expected_artifacts": [],
            })
            tasks.append({
                "id": "operator_recon",
                "title": "Bilgisayar & Ortam Durumu",
                "role": "operator",
                "objective": "Sistem donanım ve aktif masaüstü durumunu raporla.",
                "depends_on": [],
                "tools_hint": ["get_real_system_telemetry", "desktop_window_manager"],
                "expected_artifacts": [],
            })
            wave1_ids = ["scout_research", "operator_recon"]

        tasks.append({
            "id": "analyst_synthesize",
            "title": "Bulguların Analizi & Rapor Sentezi",
            "role": "analyst",
            "objective": f"Kara tahtadaki tüm bulguları sentezleyerek '{g}' için yapılandırılmış Markdown raporu (analysis_summary.md) oluştur.",
            "depends_on": list(wave1_ids),
            "tools_hint": ["execute_python_code", "write_file"],
            "expected_artifacts": ["analysis_summary.md"],
        })
        tasks.append({
            "id": "verifier_audit",
            "title": "Çıktı Doğrulama & Kalite Denetimi",
            "role": "verifier",
            "objective": "Üretilen tüm çıktıların (artifacts) mevcut ve eksiksiz olduğunu doğrula; VERIFICATION_PASSED veya VERIFICATION_FAILED bildir.",
            "depends_on": ["analyst_synthesize"],
            "tools_hint": ["read_file", "list_directory", "run_shell_command"],
            "expected_artifacts": [],
        })

        return {
            "mission_title": g[:72] or "KAM Ajan Ordusu Görevi",
            "strategy": "Paralel keşif dalgasından sonra Bilge sentezi ve Denetçi doğrulaması icra edilir.",
            "planner_mode": "deterministic_dag",
            "tasks": tasks,
        }

    def _plan_with_commander_llm(self, goal: str, hw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not self._llm_caller and not hw.get("ollama_alive"):
            return None
        commander_model = hw.get("role_models", {}).get("commander", "kam:apex")
        if commander_model == "offline_deterministic":
            return None

        sys_p = (
            "Sen KAM Ajan Ordusu Başbuğ planlayıcısısın. Yalnızca geçerli JSON üret (markdown yok). "
            "Roller: commander, scout, coder, operator, analyst, verifier. "
            "3-6 görev oluştur; bağımsız keşif görevleri depends_on:[] ile paralel dalgada olsun; "
            "en son görev verifier olsun."
        )
        usr_p = (
            f"Hedef: {goal}\n"
            f"Donanım: {hw.get('cpu_logical_cores')}T CPU, {hw.get('ram_total_gb')} GB RAM, "
            f"{hw.get('gpu_name')} ({hw.get('vram_gb')} GB VRAM).\n"
            f'Şema: {{"mission_title":"...","strategy":"...","tasks":[{{"id":"t1","title":"...",'
            f'"role":"scout|coder|operator|analyst|verifier","objective":"...","depends_on":[],'
            f'"tools_hint":["..."],"expected_artifacts":[]}}]}}'
        )
        messages = [{"role": "system", "content": sys_p}, {"role": "user", "content": usr_p}]
        try:
            if self._llm_caller is not None:
                _, raw = self._llm_caller(commander_model, messages)
            else:
                _, raw = _ollama_chat_sync(self.ollama_url, commander_model, messages, num_ctx=4096, temperature=0.1, timeout=60.0)
        except Exception:
            return None

        # Extract JSON block defensively
        text = str(raw or "").strip()
        m = re.search(r"\{.*\}", text, re.DOTALL)
        if not m:
            return None
        try:
            parsed = json.loads(m.group(0))
        except Exception:
            return None
        if not isinstance(parsed, dict) or not isinstance(parsed.get("tasks"), list) or not parsed["tasks"]:
            return None
        parsed["planner_mode"] = f"llm:{commander_model}"
        return parsed

    def plan_mission(
        self,
        goal: str,
        autonomy_mode: str = "full_sovereign",
        max_workers: Optional[int] = None,
        use_llm: bool = True,
        custom_tasks: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        clean_goal = str(goal or "").strip()
        if not clean_goal:
            return {"status": "error", "error": "Görev hedefi (goal) boş olamaz."}

        hw = HardwareArmyProfiler.probe(ollama_url=self.ollama_url, check_ollama=bool(use_llm or self._llm_caller))
        if isinstance(custom_tasks, list) and custom_tasks:
            raw_plan = {
                "mission_title": clean_goal[:72],
                "strategy": "Özel görev grafiği (Custom DAG)",
                "planner_mode": "custom_dag",
                "tasks": custom_tasks,
            }
        elif use_llm:
            raw_plan = self._plan_with_commander_llm(clean_goal, hw) or self._deterministic_decompose(clean_goal)
        else:
            raw_plan = self._deterministic_decompose(clean_goal)

        tasks = self._sanitize_tasks(raw_plan.get("tasks", []))
        waves, had_cycle = self.compute_waves(tasks)
        eff_workers = int(max_workers) if max_workers is not None else int(hw["max_parallel_workers"])
        eff_workers = max(1, min(8, eff_workers))

        role_models = hw.get("role_models", {})
        for wave in waves:
            for t in wave:
                t["assigned_model"] = role_models.get(t["role"], "offline_deterministic")
                t["role_name"] = ARMY_ROLES[t["role"]]["name"]

        return {
            "status": "planned",
            "goal": clean_goal,
            "mission_title": str(raw_plan.get("mission_title") or clean_goal[:72]),
            "strategy": str(raw_plan.get("strategy") or ""),
            "planner_mode": str(raw_plan.get("planner_mode") or "deterministic_dag"),
            "autonomy_mode": autonomy_mode,
            "effective_workers": eff_workers,
            "had_cycle_fixed": had_cycle,
            "hardware": {
                k: v for k, v in hw.items() if k != "model_sizes"
            },
            "hardware_full": hw,
            "total_tasks": sum(len(w) for w in waves),
            "total_waves": len(waves),
            "waves": waves,
            "tasks": [t for w in waves for t in w],
        }

    # ------------------------------------------------------------------
    # Event Pub/Sub for SSE Live Streaming
    # ------------------------------------------------------------------
    def _emit_event(self, run_id: str, event_type: str, data: Optional[Dict[str, Any]] = None) -> None:
        ev = {
            "type": str(event_type),
            "run_id": run_id,
            "timestamp": time.strftime("%H:%M:%S"),
            "data": dict(data or {}),
        }
        with self._lock:
            run = self._runs.get(run_id)
            if run is not None:
                run.setdefault("events", []).append(ev)
                if len(run["events"]) > 500:
                    run["events"] = run["events"][-500:]
            rt = self._runtime.get(run_id)
            subs = list(rt["subscribers"]) if rt is not None else []
        for q in subs:
            try:
                q.put_nowait(ev)
            except Exception:
                pass

    def subscribe(self, run_id: str) -> Tuple[Optional[List[Dict[str, Any]]], Optional["queue.Queue[Dict[str, Any]]"]]:
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                return None, None
            replay = copy.deepcopy(run.get("events", []))
            q: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=250)
            rt = self._runtime.get(run_id)
            if rt is not None:
                rt["subscribers"].append(q)
            return replay, q

    def unsubscribe(self, run_id: str, q: "queue.Queue[Dict[str, Any]]") -> None:
        with self._lock:
            rt = self._runtime.get(run_id)
            if rt is not None and q in rt["subscribers"]:
                rt["subscribers"].remove(q)

    # ------------------------------------------------------------------
    # Execution Engine (Parallel Waves + Self-Healing Retry Loop)
    # ------------------------------------------------------------------
    def start_mission(
        self,
        goal: str,
        autonomy_mode: str = "full_sovereign",
        max_workers: Optional[int] = None,
        max_steps_per_agent: int = 6,
        dry_run: bool = False,
        use_llm: bool = True,
        async_run: bool = True,
        custom_tasks: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        plan = self.plan_mission(
            goal=goal,
            autonomy_mode=autonomy_mode,
            max_workers=max_workers,
            use_llm=use_llm,
            custom_tasks=custom_tasks,
        )
        if plan.get("status") != "planned":
            return plan

        run_id = f"army_{uuid.uuid4().hex[:10]}"
        run_dir = os.path.join(self.runs_dir, run_id)
        blackboard = ArmyBlackboard(run_id=run_id, run_dir=run_dir)
        hw_full = plan.pop("hardware_full", {})
        slot_mgr = ModelSlotManager(
            max_concurrent_heavy=int(hw_full.get("max_concurrent_heavy_llm", 1)),
            max_concurrent_nano=int(hw_full.get("max_concurrent_nano_llm", 2)),
            model_sizes=hw_full.get("model_sizes", {}),
        )
        pause_event = threading.Event()
        pause_event.set()  # set == running
        abort_event = threading.Event()

        run_record: Dict[str, Any] = {
            "run_id": run_id,
            "goal": plan["goal"],
            "mission_title": plan["mission_title"],
            "strategy": plan["strategy"],
            "planner_mode": plan["planner_mode"],
            "autonomy_mode": autonomy_mode,
            "effective_workers": plan["effective_workers"],
            "dry_run": bool(dry_run),
            "use_llm": bool(use_llm),
            "status": "running",
            "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "completed_at": None,
            "duration_ms": 0.0,
            "hardware": plan["hardware"],
            "waves": plan["waves"],
            "tasks": plan["tasks"],
            "total_tasks": plan["total_tasks"],
            "completed_tasks": 0,
            "failed_tasks": 0,
            "retries_triggered": 0,
            "blackboard": blackboard.to_dict(),
            "final_report": "",
            "events": [],
        }

        with self._lock:
            self._runs[run_id] = run_record
            self._run_order.append(run_id)
            self._runtime[run_id] = {
                "blackboard": blackboard,
                "pause_event": pause_event,
                "abort_event": abort_event,
                "slot_manager": slot_mgr,
                "subscribers": [],
                "thread": None,
            }
            self._save_runs()

        self._emit_event(run_id, "mission_planned", {
            "mission_title": plan["mission_title"],
            "total_tasks": plan["total_tasks"],
            "total_waves": plan["total_waves"],
            "planner_mode": plan["planner_mode"],
            "effective_workers": plan["effective_workers"],
        })

        def _worker() -> None:
            self._execute_run_loop(
                run_id=run_id,
                blackboard=blackboard,
                slot_mgr=slot_mgr,
                pause_event=pause_event,
                abort_event=abort_event,
                max_steps=max_steps_per_agent,
                dry_run=dry_run,
                use_llm=use_llm,
                autonomy_mode=autonomy_mode,
            )

        if async_run:
            t = threading.Thread(target=_worker, name=f"kam-army-{run_id}", daemon=True)
            with self._lock:
                self._runtime[run_id]["thread"] = t
            t.start()
        else:
            _worker()

        return self.get_run(run_id) or run_record

    def _run_single_task(
        self,
        run_id: str,
        task: Dict[str, Any],
        dep_outputs: Dict[str, str],
        blackboard: ArmyBlackboard,
        slot_mgr: ModelSlotManager,
        pause_event: threading.Event,
        abort_event: threading.Event,
        max_steps: int,
        dry_run: bool,
        use_llm: bool,
        autonomy_mode: str,
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        task["status"] = "running"
        if dry_run:
            task["status"] = "completed"
            task["duration_ms"] = 0.0
            task["steps_used"] = 0
            task["output"] = f"[DRY-RUN] {task['role']} -> {task['title']}"
            self._emit_event(run_id, "agent_completed", {
                "task_id": task["id"],
                "role": task["role"],
                "steps_used": 0,
                "preview": task["output"],
            })
            return task

        soldier = SpecialistSoldierAgent(
            role=task["role"],
            model=task.get("assigned_model", "offline_deterministic"),
            agent=self._get_agent(),
            slot_manager=slot_mgr,
            blackboard=blackboard,
            emit_event=lambda et, d: self._emit_event(run_id, et, d),
            ollama_url=self.ollama_url,
            llm_caller=self._llm_caller,
            autonomy_mode=autonomy_mode,
            max_steps=max_steps,
        )
        res = soldier.run_task(
            task=task,
            dep_outputs=dep_outputs,
            pause_event=pause_event,
            abort_event=abort_event,
            use_llm=use_llm,
        )
        dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        task["duration_ms"] = dur_ms
        task["steps_used"] = int(res.get("steps_used", 0))
        task["output"] = str(res.get("output", ""))
        task["status"] = str(res.get("status", "completed"))
        if res.get("error"):
            task["error"] = str(res["error"])
        if res.get("verification_status"):
            task["verification_status"] = str(res["verification_status"])
        return task

    def _execute_run_loop(
        self,
        run_id: str,
        blackboard: ArmyBlackboard,
        slot_mgr: ModelSlotManager,
        pause_event: threading.Event,
        abort_event: threading.Event,
        max_steps: int,
        dry_run: bool,
        use_llm: bool,
        autonomy_mode: str,
    ) -> None:
        t0 = time.perf_counter()
        with self._lock:
            run = self._runs[run_id]
            waves = run["waves"]
            eff_workers = int(run["effective_workers"])

        outputs_by_id: Dict[str, str] = {}
        retries_done: Set[str] = set()
        completed_count = 0
        failed_count = 0

        try:
            for w_idx, wave in enumerate(waves, start=1):
                while not pause_event.is_set() and not abort_event.is_set():
                    time.sleep(0.1)
                if abort_event.is_set():
                    break

                self._emit_event(run_id, "wave_started", {
                    "wave": w_idx,
                    "total_waves": len(waves),
                    "task_ids": [t["id"] for t in wave],
                })

                with concurrent.futures.ThreadPoolExecutor(max_workers=min(eff_workers, max(1, len(wave)))) as pool:
                    futures = {}
                    for task in wave:
                        dep_out = {d: outputs_by_id.get(d, "") for d in task.get("depends_on", [])}
                        fut = pool.submit(
                            self._run_single_task,
                            run_id, task, dep_out, blackboard, slot_mgr,
                            pause_event, abort_event, max_steps, dry_run, use_llm, autonomy_mode,
                        )
                        futures[fut] = task

                    for fut in concurrent.futures.as_completed(futures):
                        task = futures[fut]
                        try:
                            done_task = fut.result()
                        except Exception as exc:
                            task["status"] = "failed"
                            task["error"] = str(exc)
                            done_task = task

                        outputs_by_id[done_task["id"]] = str(done_task.get("output", ""))
                        if done_task.get("status") == "completed":
                            completed_count += 1
                        elif done_task.get("status") == "aborted":
                            pass
                        else:
                            # Self-healing retry (at most once per failed task)
                            if not dry_run and not abort_event.is_set() and done_task["id"] not in retries_done:
                                retries_done.add(done_task["id"])
                                with self._lock:
                                    run["retries_triggered"] = int(run.get("retries_triggered", 0)) + 1
                                self._emit_event(run_id, "retry_triggered", {
                                    "task_id": done_task["id"],
                                    "role": done_task["role"],
                                    "reason": str(done_task.get("error") or done_task.get("output") or "failed")[:250],
                                })
                                retry_task = dict(done_task)
                                retry_task["id"] = f"retry_{done_task['id']}"
                                retry_task["title"] = f"[Onarım] {done_task['title']}"
                                retry_task["objective"] = (
                                    f"Önceki deneme başarısız oldu ({done_task.get('error', '')[:300]}). "
                                    f"Hatayı teşhis et ve asıl hedefi tamamla: {done_task.get('objective', '')}"
                                )
                                dep_out = {d: outputs_by_id.get(d, "") for d in done_task.get("depends_on", [])}
                                retry_res = self._run_single_task(
                                    run_id, retry_task, dep_out, blackboard, slot_mgr,
                                    pause_event, abort_event, max_steps, dry_run, use_llm, autonomy_mode,
                                )
                                with self._lock:
                                    run["tasks"].append(retry_res)
                                outputs_by_id[done_task["id"]] = str(retry_res.get("output", ""))
                                if retry_res.get("status") == "completed":
                                    done_task["status"] = "recovered"
                                    completed_count += 1
                                else:
                                    failed_count += 1
                            else:
                                failed_count += 1

                with self._lock:
                    run["completed_tasks"] = completed_count
                    run["failed_tasks"] = failed_count
                    run["blackboard"] = blackboard.to_dict()
                    self._save_runs()

            # Build final Markdown Komuta Raporu
            total_dur = round((time.perf_counter() - t0) * 1000.0, 2)
            bb_snap = blackboard.to_dict()
            report_lines = [
                f"# KAM Ajan Ordusu — Komuta Raporu",
                "",
                f"- **Görev:** {run['goal']}",
                f"- **Run ID:** `{run_id}`",
                f"- **Planlayıcı:** `{run['planner_mode']}` | **Süre:** `{total_dur} ms`",
                f"- **Görevler:** {completed_count} başarılı / {failed_count} hatalı / {run.get('retries_triggered', 0)} öz-onarım",
                "",
                "## Görev Adımları",
            ]
            for t in run["tasks"]:
                badge = "✅" if t.get("status") in ("completed", "recovered") else ("⏹️" if t.get("status") == "aborted" else "❌")
                report_lines.append(
                    f"### {badge} {t.get('title')} (`{t.get('role')}` · `{t.get('status')}` · `{t.get('duration_ms', 0)} ms`)"
                )
                if t.get("output"):
                    report_lines.append(str(t["output"])[:1000])
                report_lines.append("")

            if bb_snap.get("artifacts"):
                report_lines.append("## Üretilen Çıktılar (Artifacts)")
                for a in bb_snap["artifacts"]:
                    report_lines.append(f"- `{a['name']}` ({a['kind']}, {a['size_bytes']} B) — `{a['path']}`")
                report_lines.append("")

            final_report = "\n".join(report_lines)
            if not dry_run:
                report_path = os.path.join(blackboard.run_dir, "mission_report.md")
                try:
                    os.makedirs(blackboard.run_dir, exist_ok=True)
                    with open(report_path, "w", encoding="utf-8") as fh:
                        fh.write(final_report)
                    art = blackboard.register_artifact(report_path, producer="commander", kind="report")
                    if art:
                        self._emit_event(run_id, "artifact_created", {"role": "commander", "artifact": art})
                except Exception:
                    pass

            final_status = (
                "aborted"
                if abort_event.is_set()
                else ("completed" if failed_count == 0 else ("partial" if completed_count > 0 else "failed"))
            )
            with self._lock:
                run["status"] = final_status
                run["completed_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
                run["duration_ms"] = total_dur
                run["completed_tasks"] = completed_count
                run["failed_tasks"] = failed_count
                run["blackboard"] = blackboard.to_dict()
                run["final_report"] = final_report
                self._save_runs()

            self._emit_event(
                run_id,
                "mission_aborted" if final_status == "aborted" else "mission_completed",
                {
                    "status": final_status,
                    "duration_ms": total_dur,
                    "completed_tasks": completed_count,
                    "failed_tasks": failed_count,
                },
            )
        except Exception as exc:
            with self._lock:
                run["status"] = "failed"
                run["error"] = str(exc)
                run["completed_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
                self._save_runs()
            self._emit_event(run_id, "mission_completed", {"status": "failed", "error": str(exc)})

    # ------------------------------------------------------------------
    # Live Control & Queries
    # ------------------------------------------------------------------
    def pause_run(self, run_id: str) -> Dict[str, Any]:
        with self._lock:
            rt = self._runtime.get(run_id)
            run = self._runs.get(run_id)
            if run is None:
                return {"status": "error", "error": f"Run not found: {run_id}"}
            if rt is None or run.get("status") not in ("running", "paused"):
                return {"status": "error", "error": f"Run '{run_id}' is not active."}
            rt["pause_event"].clear()
            run["status"] = "paused"
        self._emit_event(run_id, "mission_paused", {"status": "paused"})
        return {"status": "paused", "run_id": run_id}

    def resume_run(self, run_id: str) -> Dict[str, Any]:
        with self._lock:
            rt = self._runtime.get(run_id)
            run = self._runs.get(run_id)
            if run is None:
                return {"status": "error", "error": f"Run not found: {run_id}"}
            if rt is None or run.get("status") not in ("running", "paused"):
                return {"status": "error", "error": f"Run '{run_id}' is not active."}
            rt["pause_event"].set()
            run["status"] = "running"
        self._emit_event(run_id, "mission_resumed", {"status": "running"})
        return {"status": "running", "run_id": run_id}

    def abort_run(self, run_id: str) -> Dict[str, Any]:
        with self._lock:
            rt = self._runtime.get(run_id)
            run = self._runs.get(run_id)
            if run is None:
                return {"status": "error", "error": f"Run not found: {run_id}"}
            if rt is not None:
                rt["abort_event"].set()
                rt["pause_event"].set()
            run["status"] = "aborted"
        self._emit_event(run_id, "mission_aborted", {"status": "aborted"})
        return {"status": "aborted", "run_id": run_id}

    def steer_run(self, run_id: str, instruction: str) -> Dict[str, Any]:
        text = str(instruction or "").strip()
        if not text:
            return {"status": "error", "error": "Steering instruction cannot be empty."}
        with self._lock:
            rt = self._runtime.get(run_id)
            run = self._runs.get(run_id)
            if run is None:
                return {"status": "error", "error": f"Run not found: {run_id}"}
            bb: Optional[ArmyBlackboard] = rt["blackboard"] if rt is not None else None
            if bb is not None:
                entry = bb.add_user_directive(text)
                run["blackboard"] = bb.to_dict()
            else:
                entry = {"id": f"dir_{uuid.uuid4().hex[:6]}", "text": text, "timestamp": time.strftime("%H:%M:%S")}
                run.setdefault("blackboard", {}).setdefault("user_directives", []).append(entry)
            self._save_runs()
        self._emit_event(run_id, "user_steer", {"directive": entry})
        return {"status": "ok", "run_id": run_id, "directive": entry}

    def get_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            run = self._runs.get(run_id)
            return copy.deepcopy(run) if run is not None else None

    def list_runs(self, limit: int = 25) -> List[Dict[str, Any]]:
        lim = max(1, min(100, int(limit or 25)))
        with self._lock:
            ids = list(reversed(self._run_order))[:lim]
            return [
                {
                    "run_id": r["run_id"],
                    "goal": r.get("goal", ""),
                    "mission_title": r.get("mission_title", ""),
                    "status": r.get("status", "unknown"),
                    "planner_mode": r.get("planner_mode", ""),
                    "created_at": r.get("created_at", ""),
                    "completed_at": r.get("completed_at"),
                    "duration_ms": r.get("duration_ms", 0.0),
                    "total_tasks": r.get("total_tasks", 0),
                    "completed_tasks": r.get("completed_tasks", 0),
                    "failed_tasks": r.get("failed_tasks", 0),
                    "artifact_count": len((r.get("blackboard") or {}).get("artifacts", [])),
                }
                for rid in ids
                if (r := self._runs.get(rid)) is not None
            ]

    def delete_run(self, run_id: str) -> bool:
        with self._lock:
            if run_id not in self._runs:
                return False
            rt = self._runtime.pop(run_id, None)
            if rt is not None:
                rt["abort_event"].set()
                rt["pause_event"].set()
            self._runs.pop(run_id, None)
            self._run_order = [rid for rid in self._run_order if rid != run_id]
            self._save_runs()
            return True
