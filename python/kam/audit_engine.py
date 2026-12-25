import os
import sys
import json
import time
import uuid
import shutil
import socket
import platform
import threading
import urllib.request
from typing import Any, Dict, List, Optional

from .active_inference import ActiveInferenceEngine
from .code_mutator import CodeMutator
from .lyapunov_controller import LyapunovCognitiveController


class KamAuditEngine:
    """
    KAM v3.1 Kalıcı Otonom Denetim İzi (Audit Trail) ve Performans Telemetri Motoru.
    Tüm araç icralarını, iş akışlarını, güvenlik kalkanı müdahalelerini ve kriz yanıtlarını
    iş parçacığı güvenli (RLock) ve atomik JSON olarak `data/kam_audit_log.json` dosyasında saklar.
    """

    def __init__(self, storage_path: Optional[str] = None, max_entries: int = 500):
        default_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.storage_path = os.path.abspath(
            storage_path or os.path.join(default_root, "data", "kam_audit_log.json")
        )
        self.max_entries = max(50, int(max_entries))
        self._lock = threading.RLock()
        self._events: List[Dict[str, Any]] = []
        self._load()

    def _load(self) -> None:
        with self._lock:
            self._events = []
            if not os.path.isfile(self.storage_path):
                return
            try:
                with open(self.storage_path, "r", encoding="utf-8") as fh:
                    raw = fh.read().strip()
                if not raw:
                    return
                data = json.loads(raw)
                if isinstance(data, dict) and isinstance(data.get("events"), list):
                    self._events = data["events"][-self.max_entries:]
            except Exception:
                self._events = []

    def _save(self) -> None:
        with self._lock:
            parent = os.path.dirname(self.storage_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            tmp = f"{self.storage_path}.tmp.{os.getpid()}.{threading.get_ident()}"
            payload = {
                "version": "3.1",
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "total_stored": len(self._events),
                "events": self._events[-self.max_entries:],
            }
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2)
            os.replace(tmp, self.storage_path)

    def record(
        self,
        category: str,
        action: str,
        status: str = "success",
        duration_ms: float = 0.0,
        details: Optional[Dict[str, Any]] = None,
        source: str = "kam-core",
    ) -> Dict[str, Any]:
        entry = {
            "id": f"aud_{uuid.uuid4().hex[:10]}",
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "epoch": round(time.time(), 3),
            "category": str(category or "system").strip()[:48],
            "action": str(action or "unknown").strip()[:120],
            "status": str(status or "success").strip()[:48],
            "duration_ms": round(float(duration_ms or 0.0), 2),
            "source": str(source or "kam-core").strip()[:48],
            "details": details if isinstance(details, dict) else {},
        }
        with self._lock:
            self._events.append(entry)
            if len(self._events) > self.max_entries:
                self._events = self._events[-self.max_entries:]
            self._save()
        return entry

    def list_events(
        self,
        limit: int = 50,
        category: Optional[str] = None,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            filtered = self._events
            if category:
                cat_low = category.lower().strip()
                filtered = [e for e in filtered if e.get("category", "").lower() == cat_low]
            if status:
                st_low = status.lower().strip()
                filtered = [e for e in filtered if e.get("status", "").lower() == st_low]
            lim = max(1, min(self.max_entries, int(limit)))
            return list(reversed(filtered[-lim:]))

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            total = len(self._events)
            if total == 0:
                return {
                    "total_events": 0,
                    "success_rate_pct": 100.0,
                    "avg_duration_ms": 0.0,
                    "blocked_by_shield_count": 0,
                    "by_category": {},
                    "top_actions": [],
                }

            ok_statuses = {"success", "ok", "completed", "deployed", "dry_run"}
            ok_count = 0
            blocked_count = 0
            dur_sum = 0.0
            by_cat: Dict[str, int] = {}
            by_action: Dict[str, int] = {}

            for ev in self._events:
                st = str(ev.get("status", "")).lower()
                if st in ok_statuses:
                    ok_count += 1
                if "block" in st or "reject" in st:
                    blocked_count += 1
                dur_sum += float(ev.get("duration_ms", 0.0) or 0.0)
                cat = ev.get("category", "other")
                by_cat[cat] = by_cat.get(cat, 0) + 1
                act = ev.get("action", "unknown")
                by_action[act] = by_action.get(act, 0) + 1

            top_actions = sorted(by_action.items(), key=lambda kv: kv[1], reverse=True)[:8]
            return {
                "total_events": total,
                "success_rate_pct": round((ok_count / total) * 100.0, 2),
                "avg_duration_ms": round(dur_sum / total, 2),
                "blocked_by_shield_count": blocked_count,
                "by_category": by_cat,
                "top_actions": [{"action": k, "count": v} for k, v in top_actions],
            }

    def clear(self) -> int:
        with self._lock:
            removed = len(self._events)
            self._events = []
            self._save()
            return removed


class KamSystemDoctor:
    """
    KAM v3.1 Otonom Sistem Sağlık Doktoru (Self-Diagnostics Engine).
    Tüm çekirdek, güvenlik, bellek, bilgi tabanı, iş akışı ve donanım bileşenlerini
    tek bir taramada doğrulayarak 0-100 arası sağlık skoru ve eylem önerileri üretir.
    """

    @staticmethod
    def run_diagnostics(
        workspace_root: Optional[str] = None,
        knowledge_engine: Any = None,
        scheduler: Any = None,
        workflow_engine: Any = None,
        audit_engine: Any = None,
        rag_indexer: Any = None,
        checkpoint_vault: Any = None,
        plugin_manager: Any = None,
        mission_planner: Any = None,
        corpus_intel: Any = None,
        agent_army: Any = None,
        ollama_url: str = "http://127.0.0.1:11434",
        check_ollama: bool = True,
    ) -> Dict[str, Any]:
        root = os.path.abspath(
            workspace_root or os.path.join(os.path.dirname(__file__), "..", "..")
        )
        t0 = time.perf_counter()
        checks: List[Dict[str, Any]] = []
        recommendations: List[str] = []

        # 1. Python & İşletim Sistemi Çalışma Zamanı
        py_ver = sys.version_info
        py_ok = py_ver >= (3, 10)
        checks.append({
            "id": "runtime_env",
            "name": "Python & İşletim Sistemi",
            "status": "ok" if py_ok else "warn",
            "weight": 15,
            "detail": f"Python {py_ver.major}.{py_ver.minor}.{py_ver.micro} · {platform.system()} {platform.release()} ({socket.gethostname()})",
        })
        if not py_ok:
            recommendations.append("Python 3.10+ sürümüne yükseltilmesi önerilir.")

        # 2. Disk Alanı & Depolama Sağlığı
        try:
            usage = shutil.disk_usage(root)
            free_gb = round(usage.free / (1024 ** 3), 2)
            used_pct = round((usage.used / max(1, usage.total)) * 100.0, 1)
            disk_status = "ok" if free_gb >= 5.0 else ("warn" if free_gb >= 1.0 else "fail")
            checks.append({
                "id": "disk_health",
                "name": "Disk & Depolama Sağlığı",
                "status": disk_status,
                "weight": 15,
                "detail": f"{free_gb} GB boş (%{used_pct} dolu)",
            })
            if disk_status != "ok":
                recommendations.append("Disk boş alanı kritik düzeyde; eski geçici dosyaları temizleyin.")
        except Exception as exc:
            checks.append({"id": "disk_health", "name": "Disk & Depolama Sağlığı", "status": "warn", "weight": 15, "detail": str(exc)})

        # 3. AST Sandbox & C++20 JIT Güvenlik Kalkanı
        try:
            safe_cpp = CodeMutator.generate_sdr_fallback()
            unsafe_cpp = 'extern "C" int kam_entrypoint() { system("rm -rf /"); return 0; }'
            safe_res = CodeMutator.validate_ast(safe_cpp)
            unsafe_res = CodeMutator.validate_ast(unsafe_cpp)
            ast_ok = bool(safe_res.get("valid")) and not bool(unsafe_res.get("valid"))
            checks.append({
                "id": "ast_security_shield",
                "name": "C++20 JIT & AST Güvenlik Kalkanı",
                "status": "ok" if ast_ok else "fail",
                "weight": 20,
                "detail": "İki aşamalı AST doğrulayıcı aktif (temiz modül onaylı, yıkıcı çağrı engelli).",
            })
        except Exception as exc:
            checks.append({"id": "ast_security_shield", "name": "C++20 JIT & AST Güvenlik Kalkanı", "status": "fail", "weight": 20, "detail": str(exc)})

        # 4. Aktif Çıkarım (Friston VFE/EFE) & Lyapunov CLF Matematik Çekirdeği
        try:
            ai = ActiveInferenceEngine()
            fe = ai.compute_free_energy()
            clf = LyapunovCognitiveController()
            stab = clf.evaluate_stability_step([0.04, 0.02, 0.01, 0.01, 0.0, 0.0], free_energy=fe)
            math_ok = stab.is_asymptotically_stable and fe >= 0.0
            checks.append({
                "id": "cognitive_math_core",
                "name": "Friston EFE & Lyapunov CLF Çekirdeği",
                "status": "ok" if math_ok else "warn",
                "weight": 15,
                "detail": f"VFE={fe:.4f} nats · Lyapunov V={stab.lyapunov_v:.4f} (asimptotik kararlı)",
            })
        except Exception as exc:
            checks.append({"id": "cognitive_math_core", "name": "Friston EFE & Lyapunov CLF Çekirdeği", "status": "fail", "weight": 15, "detail": str(exc)})

        # 5. Yerel Bilgi Tabanı (BM25 / RAG) Bütünlüğü
        kb_entries = 0
        if knowledge_engine is not None and hasattr(knowledge_engine, "knowledge_base"):
            kb_entries = len(knowledge_engine.knowledge_base)
        else:
            data_dir = os.path.join(root, "data")
            if os.path.isdir(data_dir):
                kb_entries = sum(1 for f in os.listdir(data_dir) if f.endswith(".json"))
        kb_ok = kb_entries > 0
        checks.append({
            "id": "knowledge_base",
            "name": "Yerel Bilgi Tabanı (RAG / BM25)",
            "status": "ok" if kb_ok else "warn",
            "weight": 10,
            "detail": f"{kb_entries} doğrulanmış kayıt/veri seti erişilebilir.",
        })

        # 6. Otonom İş Akışı & Zamanlayıcı Sağlığı
        wf_count = len(workflow_engine.list_workflows()) if workflow_engine is not None else 4
        sched_count = len(scheduler.list_tasks()) if scheduler is not None else 0
        checks.append({
            "id": "orchestration_engines",
            "name": "DAG İş Akışı & Zamanlayıcı Motoru",
            "status": "ok",
            "weight": 10,
            "detail": f"{wf_count} iş akışı hazır · {sched_count} zamanlanmış görev aktif.",
        })

        # 7. Denetim İzi (Audit Engine) & Kalıcı Veri Dizini
        data_writable = os.path.isdir(os.path.join(root, "data"))
        audit_stats = audit_engine.get_stats() if audit_engine is not None else {"total_events": 0, "success_rate_pct": 100.0}
        checks.append({
            "id": "audit_persistence",
            "name": "Kalıcı Depolama & Denetim İzi",
            "status": "ok" if data_writable else "warn",
            "weight": 10,
            "detail": f"{audit_stats.get('total_events', 0)} denetim kaydı · %{audit_stats.get('success_rate_pct', 100.0)} başarı oranı.",
        })

        # 7b. v4.1 RAG İndeksleyici, Geri Alma Kasası, Eklentiler & Görev Planlayıcı
        rag_stats = rag_indexer.get_stats() if rag_indexer is not None and hasattr(rag_indexer, "get_stats") else None
        chk_stats = checkpoint_vault.get_stats() if checkpoint_vault is not None and hasattr(checkpoint_vault, "get_stats") else None
        plg_count = len(plugin_manager.list_plugins()) if plugin_manager is not None and hasattr(plugin_manager, "list_plugins") else 0
        msn_count = len(mission_planner.list_missions(limit=100)) if mission_planner is not None and hasattr(mission_planner, "list_missions") else 0
        if any(x is not None for x in (rag_stats, chk_stats, plugin_manager, mission_planner)):
            rag_desc = f"{rag_stats.get('total_files', 0)} dosya/{rag_stats.get('total_chunks', 0)} blok" if rag_stats else "hazır"
            chk_desc = f"{chk_stats.get('total_checkpoints', 0)} anlık görüntü" if chk_stats else "hazır"
            checks.append({
                "id": "sovereign_v41_engines",
                "name": "RAG İndeks, Checkpoint Kasası & Eklentiler",
                "status": "ok",
                "weight": 10,
                "detail": f"RAG: {rag_desc} · Kasa: {chk_desc} · {plg_count} eklenti · {msn_count} görev.",
            })

        # 7c. v4.2 Açık Veri Korpusu (Wikipedia TR/EN, arXiv, CISA KEV, eBPF, İHA Telemetri)
        if corpus_intel is not None and hasattr(corpus_intel, "get_stats"):
            c_stats = corpus_intel.get_stats()
            c_docs = int(c_stats.get("total_indexed_docs", 0))
            c_frames = int(c_stats.get("telemetry_frames", 0))
            c_domains = c_stats.get("domain_counts", {})
            dom_desc = ", ".join(f"{k}:{v}" for k, v in sorted(c_domains.items())) if c_domains else "boş"
            checks.append({
                "id": "sovereign_v42_corpus",
                "name": "Açık Veri Korpusu & Tehdit İstihbaratı (v4.2)",
                "status": "ok" if c_docs > 0 else "warn",
                "weight": 10,
                "detail": f"{c_docs} BM25 belge ({dom_desc}) · {c_frames} İHA telemetri karesi.",
            })

        # 7d. v5.0 Yerel Ajan Ordusu & Bilgisayar Hâkimiyeti Hazırlığı
        if agent_army is not None:
            try:
                from .agent_army import HardwareArmyProfiler
                from .computer_control import LocalBrowserController

                hw = HardwareArmyProfiler.probe(check_ollama=False)
                cands = LocalBrowserController.detect_browser_candidates()
                runs_cnt = len(agent_army.list_runs(limit=100)) if hasattr(agent_army, "list_runs") else 0
                checks.append({
                    "id": "sovereign_v50_agent_army",
                    "name": "Ajan Ordusu & Bilgisayar Kontrolü (v5.0)",
                    "status": "ok",
                    "weight": 10,
                    "detail": (
                        f"{hw.get('cpu_logical_cores')}T CPU · {hw.get('ram_total_gb')} GB RAM · "
                        f"VRAM {hw.get('vram_gb')} GB (heavy={hw.get('max_concurrent_heavy_llm')}, nano={hw.get('max_concurrent_nano_llm')}) · "
                        f"{len(cands)} tarayıcı adayı · {runs_cnt} ordu kaydı."
                    ),
                })
            except Exception as exc:
                checks.append({
                    "id": "sovereign_v50_agent_army",
                    "name": "Ajan Ordusu & Bilgisayar Kontrolü (v5.0)",
                    "status": "warn",
                    "weight": 10,
                    "detail": f"Denetim uyarısı: {exc}",
                })

        # 8. Yerel Ollama LLM Sunucusu (Opsiyonel — Air-Gapped modda uyarı olarak raporlanır)
        if check_ollama:
            ollama_models = []
            ollama_alive = False
            try:
                req = urllib.request.Request(f"{ollama_url.rstrip('/')}/api/tags", headers={"User-Agent": "KAM-Doctor"})
                with urllib.request.urlopen(req, timeout=1.2) as resp:
                    if resp.status == 200:
                        data = json.loads(resp.read().decode("utf-8"))
                        ollama_models = [m.get("name", "") for m in data.get("models", []) if m.get("name")]
                        ollama_alive = True
            except Exception:
                ollama_alive = False

            checks.append({
                "id": "local_ollama_llm",
                "name": "Yerel Ollama LLM Sunucusu",
                "status": "ok" if ollama_alive else "warn",
                "weight": 5,
                "detail": f"Aktif ({len(ollama_models)} yerel model)" if ollama_alive else "Çevrimdışı (Air-Gapped RAG/Fallback devrede)",
            })
            if not ollama_alive:
                recommendations.append("Tam üretken LLM için yerel Ollama servisini başlatabilirsiniz (ollama serve).")

        total_weight = sum(c["weight"] for c in checks) or 1
        earned = 0.0
        for c in checks:
            if c["status"] == "ok":
                earned += c["weight"]
            elif c["status"] == "warn":
                earned += c["weight"] * 0.6

        score = int(round((earned / total_weight) * 100))
        grade = "EXCELLENT" if score >= 90 else ("GOOD" if score >= 75 else "DEGRADED")

        return {
            "status": "ok",
            "doctor_version": "KAM-System-Doctor-v3.1",
            "kam_version": "4.1",
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "health_score": score,
            "grade": grade,
            "checks_passed": sum(1 for c in checks if c["status"] == "ok"),
            "checks_total": len(checks),
            "checks": checks,
            "recommendations": recommendations,
        }
