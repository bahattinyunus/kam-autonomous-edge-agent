import os
import sys
import json
import time
import uuid
import base64
import threading
import subprocess
from typing import Any, Callable, Dict, List, Optional

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if sys.platform == "win32" else 0

VALID_ACTION_TYPES = frozenset({"notification", "workflow", "command", "army"})


def _default_windows_notification(title: str, message: str, duration_ms: int = 4000) -> Dict[str, Any]:
    """Varsayılan bloklamayan Windows masaüstü bildirimi (PowerShell -EncodedCommand + UTF-8 Base64)."""
    clean_title = (str(title or "KAM // Zamanlayıcı").strip() or "KAM // Zamanlayıcı")[:128]
    clean_msg = (str(message or clean_title).strip() or clean_title)[:500]

    if sys.platform != "win32":
        return {
            "status": "unsupported_platform",
            "title": clean_title,
            "message": clean_msg,
            "non_blocking": True,
        }

    title_b64 = base64.b64encode(clean_title.encode("utf-8")).decode("ascii")
    msg_b64 = base64.b64encode(clean_msg.encode("utf-8")).decode("ascii")
    utf8_preamble = (
        "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; "
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
    )
    ps_script = (
        utf8_preamble
        + "Add-Type -AssemblyName System.Windows.Forms,System.Drawing; "
        + "$n = New-Object System.Windows.Forms.NotifyIcon; "
        + "try { "
        + "$n.Icon = [System.Drawing.SystemIcons]::Information; "
        + "$n.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Info; "
        + f"$n.BalloonTipTitle = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{title_b64}')); "
        + f"$n.BalloonTipText = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{msg_b64}')); "
        + "$n.Visible = $true; "
        + f"$n.ShowBalloonTip({int(duration_ms)}); "
        + f"Start-Sleep -Milliseconds {min(int(duration_ms) + 500, 6000)}; "
        + "} finally { $n.Visible = $false; $n.Dispose() }"
    )
    encoded = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
    subprocess.Popen(
        ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=_CREATE_NO_WINDOW,
    )
    return {
        "status": "success",
        "title": clean_title,
        "message": clean_msg,
        "non_blocking": True,
        "engine": "Windows-NotifyIcon-Balloon",
    }


class KamSchedulerEngine:
    """
    KAM v3.0 Kalıcı, İş Parçacığı Güvenli (RLock) Otonom Görev Zamanlayıcı.
    Tek seferlik (delay_sec) ve tekrarlayan (interval_sec) görevleri atomik olarak
    `data/kam_schedules.json` dosyasında saklar ve arka plan daemon iş parçacığı ile yürütür.
    """

    def __init__(
        self,
        storage_path: Optional[str] = None,
        executor: Optional[Callable[[Dict[str, Any]], Any]] = None,
        tick_interval_sec: float = 2.0,
    ):
        default_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.storage_path = os.path.abspath(
            storage_path or os.path.join(default_root, "data", "kam_schedules.json")
        )
        self._executor = executor or self._default_executor
        self._tick_interval = max(0.2, float(tick_interval_sec))
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._tasks: List[Dict[str, Any]] = []
        self._load()

    @staticmethod
    def _default_executor(task: Dict[str, Any]) -> Dict[str, Any]:
        payload = task.get("payload") or {}
        msg = payload.get("message") or payload.get("text") or task.get("title", "KAM Görevi")
        return _default_windows_notification(title=task.get("title", "KAM // Zamanlayıcı"), message=str(msg))

    def _load(self) -> None:
        with self._lock:
            self._tasks = []
            if not os.path.isfile(self.storage_path):
                return
            try:
                with open(self.storage_path, "r", encoding="utf-8") as f:
                    raw = f.read().strip()
                if not raw:
                    return
                data = json.loads(raw)
                if isinstance(data, dict) and isinstance(data.get("schedules"), list):
                    self._tasks = [t for t in data["schedules"] if isinstance(t, dict) and t.get("id")]
                elif isinstance(data, list):
                    self._tasks = [t for t in data if isinstance(t, dict) and t.get("id")]
            except Exception:
                self._tasks = []

    def _save(self) -> None:
        with self._lock:
            parent = os.path.dirname(self.storage_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            tmp_path = f"{self.storage_path}.tmp.{os.getpid()}.{threading.get_ident()}"
            payload = {
                "version": 1,
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "schedules": self._tasks,
            }
            try:
                with open(tmp_path, "w", encoding="utf-8") as f:
                    json.dump(payload, f, ensure_ascii=False, indent=2)
                    f.flush()
                os.replace(tmp_path, self.storage_path)
            finally:
                if os.path.exists(tmp_path):
                    try:
                        os.remove(tmp_path)
                    except OSError:
                        pass

    def list_tasks(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [json.loads(json.dumps(t)) for t in self._tasks]

    def add_task(
        self,
        title: str,
        action_type: str = "notification",
        payload: Optional[Dict[str, Any]] = None,
        interval_sec: Optional[float] = None,
        delay_sec: Optional[float] = None,
    ) -> Dict[str, Any]:
        clean_title = str(title or "").strip()
        if not clean_title:
            raise ValueError("Görev başlığı (title) boş olamaz.")

        clean_action = str(action_type or "notification").lower().strip()
        if clean_action not in VALID_ACTION_TYPES:
            raise ValueError(
                f"Geçersiz action_type: '{clean_action}'. Desteklenenler: {sorted(VALID_ACTION_TYPES)}"
            )

        parsed_interval: Optional[float] = None
        if interval_sec is not None:
            try:
                parsed_interval = float(interval_sec)
            except (TypeError, ValueError):
                raise ValueError("interval_sec sayısal olmalıdır.")
            if parsed_interval < 1:
                raise ValueError("interval_sec en az 1 saniye olmalıdır.")

        parsed_delay: Optional[float] = None
        if delay_sec is not None:
            try:
                parsed_delay = float(delay_sec)
            except (TypeError, ValueError):
                raise ValueError("delay_sec sayısal olmalıdır.")
            if parsed_delay < 1:
                raise ValueError("delay_sec en az 1 saniye olmalıdır.")

        if parsed_interval is None and parsed_delay is None:
            parsed_delay = 60.0

        if payload is None:
            clean_payload: Dict[str, Any] = {}
        elif isinstance(payload, dict):
            clean_payload = dict(payload)
        else:
            clean_payload = {"message": str(payload)}

        now_ts = time.time()
        initial_offset = parsed_delay if parsed_delay is not None else parsed_interval
        next_run_at = now_ts + float(initial_offset)

        task: Dict[str, Any] = {
            "id": f"sched-{uuid.uuid4().hex[:8]}",
            "title": clean_title,
            "action_type": clean_action,
            "payload": clean_payload,
            "delay_sec": parsed_delay,
            "interval_sec": parsed_interval,
            "recurring": parsed_interval is not None,
            "status": "scheduled",
            "created_at": now_ts,
            "created_at_iso": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now_ts)),
            "next_run_at": next_run_at,
            "last_run_at": None,
            "run_count": 0,
            "last_result": None,
        }

        with self._lock:
            self._tasks.append(task)
            self._save()
            return json.loads(json.dumps(task))

    def delete_task(self, task_id: str) -> bool:
        target_id = str(task_id or "").strip()
        if not target_id:
            return False
        with self._lock:
            before = len(self._tasks)
            self._tasks = [t for t in self._tasks if str(t.get("id")) != target_id]
            if len(self._tasks) < before:
                self._save()
                return True
            return False

    def run_due_tasks(self, now_ts: Optional[float] = None) -> List[Dict[str, Any]]:
        now = float(now_ts) if now_ts is not None else time.time()
        due_snapshots: List[Dict[str, Any]] = []

        with self._lock:
            for t in self._tasks:
                if t.get("status") != "scheduled":
                    continue
                nra = t.get("next_run_at")
                if nra is not None and float(nra) <= now:
                    due_snapshots.append(json.loads(json.dumps(t)))

        if not due_snapshots:
            return []

        executions: List[Dict[str, Any]] = []
        for snap in due_snapshots:
            exec_status = "success"
            try:
                exec_result = self._executor(snap)
            except Exception as exc:
                exec_status = "error"
                exec_result = {"status": "error", "error": str(exc)}

            with self._lock:
                for t in self._tasks:
                    if t.get("id") == snap["id"]:
                        t["last_run_at"] = now
                        t["run_count"] = int(t.get("run_count", 0)) + 1
                        t["last_result"] = exec_result if isinstance(exec_result, (dict, list, str, int, float, bool, type(None))) else str(exec_result)
                        if t.get("recurring") and t.get("interval_sec"):
                            t["next_run_at"] = now + float(t["interval_sec"])
                            t["status"] = "scheduled"
                        else:
                            t["next_run_at"] = None
                            t["status"] = "completed"
                        break

            executions.append({
                "task_id": snap["id"],
                "title": snap["title"],
                "action_type": snap["action_type"],
                "status": exec_status,
                "result": exec_result,
                "ran_at": now,
            })

        with self._lock:
            self._save()

        return executions

    def _loop(self) -> None:
        while not self._stop_event.wait(self._tick_interval):
            try:
                self.run_due_tasks()
            except Exception:
                pass

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._loop,
                name="KamSchedulerEngine",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout: float = 3.0) -> None:
        with self._lock:
            thread = self._thread
            self._stop_event.set()
            self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
