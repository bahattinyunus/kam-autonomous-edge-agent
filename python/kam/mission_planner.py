import json
import os
import re
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Optional


class KamMissionPlanner:
    """
    KAM v4.1 Otonom Görev Ayrıştırma ve İcra Planlayıcısı (Mission Control).
    - Yüksek seviyeli Türkçe veya İngilizce komutan hedeflerini deterministik alt-görev
      adımlarına (Mission Phases) ayırır.
    - Her adım için Beklenen Serbest Enerji (EFE) azaltım tahmini, öncelik ve araç bağlaması üretir.
    - Dry-run (planlama) ve canlı icra (execute) modlarını destekler; icra geçmişini
      atomik JSON olarak `data/kam_missions.json` dosyasında saklar.
    """

    def __init__(
        self,
        storage_path: Optional[str] = None,
        tool_executor: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
        audit_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        default_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.storage_path = os.path.abspath(
            storage_path or os.path.join(default_root, "data", "kam_missions.json")
        )
        self._tool_executor = tool_executor
        self._audit_callback = audit_callback
        self._lock = threading.RLock()
        self._missions: List[Dict[str, Any]] = []
        self._load()

    def set_tool_executor(self, executor: Callable[[str, Dict[str, Any]], Dict[str, Any]]) -> None:
        self._tool_executor = executor

    def set_audit_callback(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        self._audit_callback = callback

    def _load(self) -> None:
        with self._lock:
            self._missions = []
            if not os.path.isfile(self.storage_path):
                return
            try:
                with open(self.storage_path, "r", encoding="utf-8") as fh:
                    raw = fh.read().strip()
                if not raw:
                    return
                data = json.loads(raw)
                if isinstance(data, dict) and isinstance(data.get("missions"), list):
                    self._missions = data["missions"][-100:]
            except Exception:
                self._missions = []

    def _save(self) -> None:
        with self._lock:
            parent = os.path.dirname(self.storage_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            tmp = f"{self.storage_path}.tmp.{os.getpid()}.{threading.get_ident()}"
            payload = {
                "version": "4.1",
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "total": len(self._missions),
                "missions": self._missions[-100:],
            }
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2)
            os.replace(tmp, self.storage_path)

    # ------------------------------------------------------------------
    # Hedef Ayrıştırma (Goal Decomposition)
    # ------------------------------------------------------------------
    @staticmethod
    def _decompose_goal(goal: str) -> List[Dict[str, Any]]:
        g = str(goal or "").strip()
        gl = g.lower()
        steps: List[Dict[str, Any]] = []

        def add_step(step_id: str, title: str, tool: str, arguments: Dict[str, Any], efe_gain: float, phase: str) -> None:
            if any(s["id"] == step_id for s in steps):
                return
            steps.append({
                "id": step_id,
                "title": title,
                "phase": phase,
                "tool": tool,
                "arguments": arguments,
                "expected_fe_reduction": round(efe_gain, 3),
                "status": "pending",
            })

        # 1. Sistem / Donanım / Performans
        if any(k in gl for k in ("sistem", "donanım", "donanim", "cpu", "ram", "gpu", "sağlık", "saglik", "health", "telemetry", "performans")):
            add_step("telemetry_probe", "Gerçek Donanım & GPU Telemetrisi", "get_real_system_telemetry", {}, 0.24, "recon")
            add_step("process_audit", "Aktif Süreç ve Kaynak Denetimi", "manage_processes", {"action": "list"}, 0.18, "recon")

        # 2. Kod / Proje / RAG / Arama
        if any(k in gl for k in ("kod", "proje", "repo", "codebase", "mimari", "rag", "indeks", "index", "tara", "analiz")):
            add_step("codebase_scan", "Kod Külliyatı & Mimari Analiz", "analyze_codebase", {}, 0.26, "analysis")
            add_step("rag_index", "Çalışma Alanı RAG Semantik İndeksleme", "rag_index_workspace", {}, 0.22, "analysis")

        # 3. Ağ / Güvenlik / Siber / Port
        if any(k in gl for k in ("ağ", "ag", "network", "port", "güvenlik", "guvenlik", "secops", "security", "siber", "savunma")):
            add_step("network_audit", "Ağ Arayüzleri ve Açık Port Denetimi", "network_probe", {"action": "status"}, 0.25, "security")
            add_step("cbf_defense", "Nöro-Sembolik CBF Güvenlik Kalkanı Doğrulaması", "kam_defense_tool", {"tool_name": "evaluate_lyapunov_council", "arguments": {"crisis_hint": "THERMAL"}}, 0.21, "security")

        # 4. Git / Sürüm / Eklenti
        if any(k in gl for k in ("git", "commit", "branch", "eklenti", "plugin")):
            add_step("git_sentinel", "Git Sentinel Depo Durumu", "run_plugin", {"plugin_name": "git_sentinel", "arguments": {}}, 0.19, "recon")

        # 5. Masaüstü / Pencere / Disk
        if any(k in gl for k in ("masaüstü", "masaustu", "pencere", "desktop", "window", "disk")):
            add_step("window_map", "Açık Pencere ve Masaüstü Haritası", "desktop_window_manager", {"action": "list_windows"}, 0.16, "recon")
            add_step("disk_check", "Disk Sürücüleri ve Depolama Kontrolü", "os_hardware_control", {"action": "drives"}, 0.15, "recon")

        # Hiçbir özel anahtar kelime eşleşmediyse dengeli genel keşif planı kur
        if not steps:
            add_step("telemetry_probe", "Sistem Telemetri Durum Tespiti", "get_real_system_telemetry", {}, 0.22, "recon")
            add_step("codebase_scan", "Çalışma Alanı Kod Analizi", "analyze_codebase", {}, 0.20, "analysis")
            add_step("pulse_verify", "Sistem Nabzı Doğrulaması", "run_plugin", {"plugin_name": "system_pulse", "arguments": {}}, 0.15, "verify")

        return steps

    def plan_mission(
        self,
        goal: str,
        custom_steps: Optional[List[Dict[str, Any]]] = None,
        persist: bool = True,
    ) -> Dict[str, Any]:
        clean_goal = str(goal or "").strip()
        if not clean_goal:
            return {"status": "error", "error": "Görev hedefi (goal) boş olamaz."}

        if isinstance(custom_steps, list) and custom_steps:
            steps = []
            for idx, st in enumerate(custom_steps, start=1):
                if not isinstance(st, dict) or not st.get("tool"):
                    continue
                steps.append({
                    "id": str(st.get("id") or f"step_{idx}"),
                    "title": str(st.get("title") or st["tool"]),
                    "phase": str(st.get("phase") or "execution"),
                    "tool": str(st["tool"]),
                    "arguments": st.get("arguments") if isinstance(st.get("arguments"), dict) else {},
                    "expected_fe_reduction": round(float(st.get("expected_fe_reduction", 0.15)), 3),
                    "status": "pending",
                })
            if not steps:
                return {"status": "error", "error": "custom_steps içinde geçerli 'tool' adımı bulunamadı."}
        else:
            steps = self._decompose_goal(clean_goal)

        total_fe_gain = round(sum(s["expected_fe_reduction"] for s in steps), 3)
        mission = {
            "id": f"msn_{uuid.uuid4().hex[:10]}",
            "goal": clean_goal,
            "status": "planned",
            "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "executed_at": None,
            "duration_ms": 0.0,
            "total_steps": len(steps),
            "completed_steps": 0,
            "expected_total_fe_reduction": total_fe_gain,
            "steps": steps,
        }

        if persist:
            with self._lock:
                self._missions.append(mission)
                if len(self._missions) > 100:
                    self._missions = self._missions[-100:]
                self._save()

        return {"status": "planned", "mission": mission}

    def execute_mission(
        self,
        goal: Optional[str] = None,
        mission_id: Optional[str] = None,
        custom_steps: Optional[List[Dict[str, Any]]] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """Mevcut bir planı veya yeni hedefi adım adım icra eder."""
        t0 = time.perf_counter()
        mission = None

        if mission_id:
            with self._lock:
                for m in self._missions:
                    if m.get("id") == mission_id:
                        mission = m
                        break
            if mission is None:
                return {"status": "error", "error": f"Görev bulunamadı: {mission_id}"}
        else:
            planned = self.plan_mission(goal or "", custom_steps=custom_steps, persist=True)
            if planned.get("status") != "planned":
                return planned
            mission = planned["mission"]

        if not dry_run and self._tool_executor is None:
            return {"status": "error", "error": "Görev icrası için tool_executor bağlı değil."}

        mission["status"] = "running"
        mission["executed_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        completed = 0
        failed = 0

        for step in mission["steps"]:
            st0 = time.perf_counter()
            if dry_run:
                step["status"] = "dry_run"
                step["duration_ms"] = 0.0
                step["result_preview"] = f"[DRY-RUN] {step['tool']}({step['arguments']})"
                completed += 1
                continue

            try:
                res = self._tool_executor(step["tool"], dict(step.get("arguments", {})))
                dur_ms = round((time.perf_counter() - st0) * 1000.0, 2)
                step["duration_ms"] = dur_ms
                res_status = str(res.get("status", "success")).lower() if isinstance(res, dict) else "success"
                if res_status in ("error", "blocked", "rejected", "failed"):
                    step["status"] = "failed"
                    failed += 1
                else:
                    step["status"] = "completed"
                    completed += 1
                preview = json.dumps(res, ensure_ascii=False, default=str) if isinstance(res, (dict, list)) else str(res)
                step["result_preview"] = preview[:400]
            except Exception as exc:
                step["status"] = "failed"
                step["duration_ms"] = round((time.perf_counter() - st0) * 1000.0, 2)
                step["result_preview"] = f"Exception: {exc}"
                failed += 1

        total_dur = round((time.perf_counter() - t0) * 1000.0, 2)
        mission["completed_steps"] = completed
        mission["failed_steps"] = failed
        mission["duration_ms"] = total_dur
        if dry_run:
            mission["status"] = "dry_run"
        elif failed == 0:
            mission["status"] = "completed"
        elif completed > 0:
            mission["status"] = "partial"
        else:
            mission["status"] = "failed"

        with self._lock:
            self._save()

        if self._audit_callback:
            try:
                self._audit_callback({
                    "category": "mission",
                    "action": f"execute:{mission['id']}",
                    "status": mission["status"],
                    "duration_ms": total_dur,
                    "source": "mission_planner",
                    "details": {
                        "goal": mission["goal"][:120],
                        "completed_steps": completed,
                        "failed_steps": failed,
                    },
                })
            except Exception:
                pass

        return {"status": mission["status"], "mission": mission}

    def list_missions(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self._lock:
            lim = max(1, min(100, int(limit)))
            return list(reversed(self._missions[-lim:]))

    def get_mission(self, mission_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            for m in self._missions:
                if m.get("id") == mission_id:
                    return dict(m)
        return None
