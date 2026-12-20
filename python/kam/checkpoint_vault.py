import difflib
import hashlib
import json
import os
import re
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Optional


_CHECKPOINT_ID_RE = re.compile(r"^chk_[a-f0-9]{8,16}$")


class KamCheckpointVault:
    """
    KAM v4.1 Atomik Dosya Anlık Görüntü (Snapshot) ve Geri Alma (Rollback) Kasası.
    - Otonom ajan herhangi bir dosyayı yazmadan, düzenlemeden veya silmeden önce
      SHA-256 tekilleştirilmiş (deduplicated) yedeğini `data/checkpoints/` altında saklar.
    - Kayıt defterini `RLock` ve atomik yazım ile `data/kam_checkpoints.json` içinde tutar.
    - Birleşik fark (unified diff) karşılaştırması ve tek tıkla atomik geri yükleme (rollback) sunar.
    """

    MAX_SNAPSHOT_BYTES = 5 * 1024 * 1024  # 5 MB per file snapshot

    def __init__(
        self,
        storage_path: Optional[str] = None,
        blobs_dir: Optional[str] = None,
        max_entries: int = 200,
        audit_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        default_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.storage_path = os.path.abspath(
            storage_path or os.path.join(default_root, "data", "kam_checkpoints.json")
        )
        self.blobs_dir = os.path.abspath(
            blobs_dir or os.path.join(os.path.dirname(self.storage_path), "checkpoints")
        )
        self.max_entries = max(20, int(max_entries))
        self._audit_callback = audit_callback
        self._lock = threading.RLock()
        self._entries: List[Dict[str, Any]] = []
        self._load()

    def set_audit_callback(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        self._audit_callback = callback

    def _emit_audit(self, action: str, status: str, details: Dict[str, Any], duration_ms: float = 0.0) -> None:
        if self._audit_callback:
            try:
                self._audit_callback({
                    "category": "checkpoint",
                    "action": action,
                    "status": status,
                    "duration_ms": round(duration_ms, 2),
                    "source": "checkpoint_vault",
                    "details": details,
                })
            except Exception:
                pass

    def _load(self) -> None:
        with self._lock:
            self._entries = []
            if not os.path.isfile(self.storage_path):
                return
            try:
                with open(self.storage_path, "r", encoding="utf-8") as fh:
                    raw = fh.read().strip()
                if not raw:
                    return
                data = json.loads(raw)
                if isinstance(data, dict) and isinstance(data.get("checkpoints"), list):
                    self._entries = data["checkpoints"][-self.max_entries:]
            except Exception:
                self._entries = []

    def _save(self) -> None:
        with self._lock:
            parent = os.path.dirname(self.storage_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            tmp = f"{self.storage_path}.tmp.{os.getpid()}.{threading.get_ident()}"
            payload = {
                "version": "4.1",
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "total": len(self._entries),
                "checkpoints": self._entries[-self.max_entries:],
            }
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2)
            os.replace(tmp, self.storage_path)

    def _blob_path(self, sha256_hex: str) -> str:
        return os.path.join(self.blobs_dir, f"{sha256_hex}.blob")

    def _gc_orphan_blobs(self) -> None:
        """Referansı kalmayan eski blob dosyalarını temizler."""
        if not os.path.isdir(self.blobs_dir):
            return
        active_hashes = {e.get("sha256") for e in self._entries if e.get("sha256")}
        try:
            for fname in os.listdir(self.blobs_dir):
                if not fname.endswith(".blob"):
                    continue
                h = fname[:-5]
                if h not in active_hashes:
                    try:
                        os.remove(os.path.join(self.blobs_dir, fname))
                    except OSError:
                        pass
        except OSError:
            pass

    def create_checkpoint(
        self,
        target_path: str,
        reason: str = "pre_mutation_snapshot",
        source: str = "autonomous_agent",
    ) -> Dict[str, Any]:
        """Mevcut bir dosyanın atomik anlık görüntüsünü alır."""
        t0 = time.perf_counter()
        abs_path = os.path.abspath(str(target_path or "").strip())
        if not abs_path or not os.path.isfile(abs_path):
            return {"status": "skipped", "reason": "file_not_found", "path": abs_path}

        try:
            size = os.path.getsize(abs_path)
        except OSError as exc:
            return {"status": "error", "error": str(exc), "path": abs_path}

        if size > self.MAX_SNAPSHOT_BYTES:
            return {
                "status": "skipped",
                "reason": "exceeds_max_snapshot_bytes",
                "size_bytes": size,
                "path": abs_path,
            }

        try:
            with open(abs_path, "rb") as fh:
                raw_bytes = fh.read()
        except OSError as exc:
            return {"status": "error", "error": str(exc), "path": abs_path}

        sha = hashlib.sha256(raw_bytes).hexdigest()
        is_binary = b"\x00" in raw_bytes[:2048]

        with self._lock:
            os.makedirs(self.blobs_dir, exist_ok=True)
            blob_file = self._blob_path(sha)
            if not os.path.isfile(blob_file):
                tmp_blob = f"{blob_file}.tmp.{os.getpid()}.{threading.get_ident()}"
                with open(tmp_blob, "wb") as bf:
                    bf.write(raw_bytes)
                os.replace(tmp_blob, blob_file)

            entry = {
                "id": f"chk_{uuid.uuid4().hex[:10]}",
                "path": abs_path,
                "filename": os.path.basename(abs_path),
                "sha256": sha,
                "size_bytes": len(raw_bytes),
                "is_binary": is_binary,
                "reason": str(reason or "snapshot")[:120],
                "source": str(source or "kam")[:48],
                "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "epoch": round(time.time(), 3),
                "restored_count": 0,
            }
            self._entries.append(entry)
            if len(self._entries) > self.max_entries:
                self._entries = self._entries[-self.max_entries:]
                self._gc_orphan_blobs()
            self._save()

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self._emit_audit("create_checkpoint", "success", {"id": entry["id"], "path": abs_path, "reason": entry["reason"]}, elapsed_ms)
        return {"status": "created", "checkpoint": dict(entry)}

    def list_checkpoints(self, limit: int = 50, path_filter: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            items = self._entries
            if path_filter:
                pf = path_filter.lower().strip()
                items = [e for e in items if pf in e.get("path", "").lower() or pf in e.get("filename", "").lower()]
            lim = max(1, min(self.max_entries, int(limit)))
            return [dict(e) for e in reversed(items[-lim:])]

    def get_checkpoint(self, checkpoint_id: str) -> Optional[Dict[str, Any]]:
        if not isinstance(checkpoint_id, str) or not _CHECKPOINT_ID_RE.match(checkpoint_id.strip()):
            return None
        cid = checkpoint_id.strip()
        with self._lock:
            for e in self._entries:
                if e.get("id") == cid:
                    return dict(e)
        return None

    def diff_checkpoint(self, checkpoint_id: str, max_lines: int = 200) -> Dict[str, Any]:
        """Anlık görüntü ile mevcut dosya arasındaki unified diff'i hesaplar."""
        entry = self.get_checkpoint(checkpoint_id)
        if not entry:
            return {"status": "error", "error": f"Checkpoint bulunamadı: {checkpoint_id}"}

        blob_file = self._blob_path(entry["sha256"])
        if not os.path.isfile(blob_file):
            return {"status": "error", "error": "Checkpoint blob dosyası eksik."}
        if entry.get("is_binary"):
            return {"status": "binary", "id": entry["id"], "path": entry["path"], "diff": "(İkili dosya — metin farkı gösterilemiyor)"}

        with open(blob_file, "rb") as bf:
            snap_text = bf.read().decode("utf-8", errors="replace")

        target_path = entry["path"]
        exists_now = os.path.isfile(target_path)
        if exists_now:
            with open(target_path, "rb") as tf:
                curr_text = tf.read().decode("utf-8", errors="replace")
        else:
            curr_text = ""

        diff_lines = list(
            difflib.unified_diff(
                snap_text.splitlines(),
                curr_text.splitlines(),
                fromfile=f"snapshot:{entry['id']} ({entry['created_at']})",
                tofile=f"current:{entry['filename']}" + (" [DELETED]" if not exists_now else ""),
                lineterm="",
            )
        )
        truncated = len(diff_lines) > max_lines
        return {
            "status": "success",
            "id": entry["id"],
            "path": target_path,
            "file_exists_now": exists_now,
            "changed": bool(diff_lines),
            "truncated": truncated,
            "diff": "\n".join(diff_lines[:max_lines]),
        }

    def restore_checkpoint(self, checkpoint_id: str) -> Dict[str, Any]:
        """Anlık görüntüyü atomik olarak hedef dosya yoluna geri yükler."""
        t0 = time.perf_counter()
        if not isinstance(checkpoint_id, str) or not _CHECKPOINT_ID_RE.match(checkpoint_id.strip()):
            return {"status": "error", "error": "Geçersiz checkpoint kimliği."}
        cid = checkpoint_id.strip()

        with self._lock:
            target_entry = None
            for e in self._entries:
                if e.get("id") == cid:
                    target_entry = e
                    break
            if not target_entry:
                return {"status": "error", "error": f"Checkpoint bulunamadı: {cid}"}

            blob_file = self._blob_path(target_entry["sha256"])
            if not os.path.isfile(blob_file):
                return {"status": "error", "error": "Checkpoint blob verisi diskte bulunamadı."}

            with open(blob_file, "rb") as bf:
                raw_bytes = bf.read()

            dest_path = target_entry["path"]
            parent = os.path.dirname(dest_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            tmp_dest = f"{dest_path}.restore.{os.getpid()}.{threading.get_ident()}"
            with open(tmp_dest, "wb") as df:
                df.write(raw_bytes)
            os.replace(tmp_dest, dest_path)

            target_entry["restored_count"] = int(target_entry.get("restored_count", 0)) + 1
            target_entry["last_restored_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            self._save()
            result_entry = dict(target_entry)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self._emit_audit("restore_checkpoint", "success", {"id": cid, "path": dest_path}, elapsed_ms)
        return {
            "status": "restored",
            "id": cid,
            "path": dest_path,
            "size_bytes": len(raw_bytes),
            "elapsed_ms": round(elapsed_ms, 2),
            "checkpoint": result_entry,
        }

    def delete_checkpoint(self, checkpoint_id: str) -> bool:
        if not isinstance(checkpoint_id, str) or not _CHECKPOINT_ID_RE.match(checkpoint_id.strip()):
            return False
        cid = checkpoint_id.strip()
        with self._lock:
            before = len(self._entries)
            self._entries = [e for e in self._entries if e.get("id") != cid]
            if len(self._entries) == before:
                return False
            self._gc_orphan_blobs()
            self._save()
            return True

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            unique_blobs = {e.get("sha256") for e in self._entries if e.get("sha256")}
            total_bytes = sum(int(e.get("size_bytes", 0)) for e in self._entries)
            return {
                "total_checkpoints": len(self._entries),
                "unique_blobs": len(unique_blobs),
                "total_logical_bytes": total_bytes,
                "storage_path": self.storage_path,
                "blobs_dir": self.blobs_dir,
            }
