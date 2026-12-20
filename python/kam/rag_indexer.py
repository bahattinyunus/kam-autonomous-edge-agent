import hashlib
import json
import math
import os
import re
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple


_TR_TRANSLATION = str.maketrans({
    "İ": "i", "I": "i", "ı": "i",
    "Ş": "s", "ş": "s",
    "Ğ": "g", "ğ": "g",
    "Ü": "u", "ü": "u",
    "Ö": "o", "ö": "o",
    "Ç": "c", "ç": "c",
    "Â": "a", "â": "a",
    "Î": "i", "î": "i",
    "Û": "u", "û": "u",
})

_TOKEN_RE = re.compile(r"[a-z0-9_]{2,}")

_STOPWORDS: Set[str] = {
    "bir", "bu", "su", "ve", "ile", "icin", "gibi", "daha", "cok", "ama", "fakat",
    "veya", "ya", "da", "de", "ki", "mi", "mu", "ne", "nedir", "nasil", "neden",
    "the", "and", "for", "with", "this", "that", "from", "are", "was", "were",
    "into", "true", "false", "none", "null", "self", "return", "import", "def",
}

DEFAULT_INDEXABLE_EXTS: Set[str] = {
    ".py", ".cpp", ".hpp", ".cc", ".h", ".c", ".md", ".txt", ".json",
    ".yaml", ".yml", ".toml", ".js", ".ts", ".html", ".css", ".ps1", ".sh",
}

DEFAULT_IGNORED_DIRS: Set[str] = {
    ".git", "__pycache__", ".pytest_cache", "node_modules", ".venv", "venv",
    "build", "dist", ".mypy_cache", ".ruff_cache", "checkpoints", "models",
}


class KamWorkspaceRAG:
    """
    KAM v4.1 Yerel Çalışma Alanı ve Belge Semantik RAG İndeksleyici.
    - Çalışma dizini kod dosyalarını ve yüklenen belgeleri örtüşen (overlapping) satır
      bloklarına (chunks) böler.
    - SHA-256 içerik özeti ile artımlı (incremental) indeksleme yapar; değişmemiş dosyaları
      yeniden ayrıştırmaz.
    - Okapi BM25 + karakter 3-gram (trigram) hibrit puanlama ile Türkçe ve teknik kod
      terimlerinde yüksek isabetli arama sunar.
    - İş parçacığı güvenli (RLock) ve atomik JSON kalıcılığı (`data/kam_rag_index.json`).
    """

    BM25_K1 = 1.5
    BM25_B = 0.75
    MAX_FILE_BYTES = 512 * 1024  # 512 KB per text file

    def __init__(
        self,
        storage_path: Optional[str] = None,
        workspace_root: Optional[str] = None,
        chunk_lines: int = 45,
        chunk_overlap: int = 10,
    ):
        default_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.workspace_root = os.path.abspath(workspace_root or default_root)
        self.storage_path = os.path.abspath(
            storage_path or os.path.join(default_root, "data", "kam_rag_index.json")
        )
        self.chunk_lines = max(10, int(chunk_lines))
        self.chunk_overlap = max(0, min(self.chunk_lines - 1, int(chunk_overlap)))
        self._lock = threading.RLock()
        self._files: Dict[str, Dict[str, Any]] = {}  # rel_path -> {sha256, size, mtime, ext, chunk_ids}
        self._chunks: Dict[str, Dict[str, Any]] = {}  # chunk_id -> {id, path, ext, start_line, end_line, text, tf, length}
        self._idf: Dict[str, float] = {}
        self._avg_chunk_len: float = 1.0
        self._last_indexed_at: Optional[str] = None
        self._load()

    # ------------------------------------------------------------------
    # Metin Normalizasyonu ve Tokenizasyon
    # ------------------------------------------------------------------
    @classmethod
    def normalize_text(cls, text: str) -> str:
        return str(text or "").translate(_TR_TRANSLATION).lower()

    @classmethod
    def tokenize(cls, text: str) -> List[str]:
        norm = cls.normalize_text(text)
        raw_tokens = _TOKEN_RE.findall(norm)
        tokens: List[str] = []
        for tok in raw_tokens:
            if tok in _STOPWORDS:
                continue
            tokens.append(tok)
            # Snake_case alt parçalarını da ekle (örn: active_inference -> active, inference)
            if "_" in tok:
                for sub in tok.split("_"):
                    if len(sub) >= 2 and sub not in _STOPWORDS:
                        tokens.append(sub)
        return tokens

    @staticmethod
    def _trigrams(text: str) -> Set[str]:
        cleaned = re.sub(r"\s+", " ", text.strip())
        if len(cleaned) < 3:
            return {cleaned} if cleaned else set()
        return {cleaned[i:i + 3] for i in range(len(cleaned) - 2)}

    # ------------------------------------------------------------------
    # Kalıcılık (Atomik JSON)
    # ------------------------------------------------------------------
    def _load(self) -> None:
        with self._lock:
            self._files = {}
            self._chunks = {}
            self._last_indexed_at = None
            if not os.path.isfile(self.storage_path):
                self._rebuild_idf()
                return
            try:
                with open(self.storage_path, "r", encoding="utf-8") as fh:
                    raw = fh.read().strip()
                if not raw:
                    self._rebuild_idf()
                    return
                data = json.loads(raw)
                if isinstance(data, dict):
                    files = data.get("files", {})
                    chunks = data.get("chunks", {})
                    if isinstance(files, dict):
                        self._files = files
                    if isinstance(chunks, dict):
                        self._chunks = chunks
                    self._last_indexed_at = data.get("updated_at")
            except Exception:
                self._files = {}
                self._chunks = {}
            self._rebuild_idf()

    def _save(self) -> None:
        with self._lock:
            parent = os.path.dirname(self.storage_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            tmp = f"{self.storage_path}.tmp.{os.getpid()}.{threading.get_ident()}"
            self._last_indexed_at = time.strftime("%Y-%m-%d %H:%M:%S")
            payload = {
                "version": "4.1",
                "updated_at": self._last_indexed_at,
                "workspace_root": self.workspace_root,
                "files": self._files,
                "chunks": self._chunks,
            }
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False)
            os.replace(tmp, self.storage_path)

    def _rebuild_idf(self) -> None:
        total_docs = len(self._chunks)
        if total_docs == 0:
            self._idf = {}
            self._avg_chunk_len = 1.0
            return
        df: Dict[str, int] = {}
        total_len = 0
        for ch in self._chunks.values():
            tf = ch.get("tf", {})
            total_len += int(ch.get("length", 0))
            for term in tf.keys():
                df[term] = df.get(term, 0) + 1
        self._avg_chunk_len = max(1.0, total_len / float(total_docs))
        self._idf = {
            term: math.log(1.0 + (total_docs - freq + 0.5) / (freq + 0.5))
            for term, freq in df.items()
        }

    # ------------------------------------------------------------------
    # İndeksleme
    # ------------------------------------------------------------------
    def _rel_key(self, file_path: str) -> str:
        abs_p = os.path.abspath(file_path)
        try:
            rel = os.path.relpath(abs_p, self.workspace_root)
        except ValueError:
            rel = abs_p
        return rel.replace("\\", "/")

    def _chunk_content(self, rel_path: str, ext: str, text: str) -> List[Dict[str, Any]]:
        lines = text.splitlines()
        if not lines:
            return []
        chunks: List[Dict[str, Any]] = []
        step = max(1, self.chunk_lines - self.chunk_overlap)
        idx = 0
        seq = 0
        while idx < len(lines):
            end_idx = min(len(lines), idx + self.chunk_lines)
            block_text = "\n".join(lines[idx:end_idx]).strip()
            if block_text:
                tokens = self.tokenize(f"{rel_path} {block_text}")
                tf: Dict[str, int] = {}
                for t in tokens:
                    tf[t] = tf.get(t, 0) + 1
                chunk_id = f"{hashlib.sha1(f'{rel_path}:{seq}'.encode('utf-8')).hexdigest()[:14]}"
                chunks.append({
                    "id": chunk_id,
                    "path": rel_path,
                    "ext": ext,
                    "start_line": idx + 1,
                    "end_line": end_idx,
                    "text": block_text[:2800],
                    "tf": tf,
                    "length": len(tokens),
                })
                seq += 1
            if end_idx >= len(lines):
                break
            idx += step
        return chunks

    def index_file(self, file_path: str, force: bool = False, persist: bool = True) -> Dict[str, Any]:
        """Tek bir dosyayı artımlı olarak (SHA-256 kontrolüyle) indeksler."""
        abs_path = os.path.abspath(file_path)
        if not os.path.isfile(abs_path):
            return {"status": "error", "error": f"Dosya bulunamadı: {file_path}"}
        try:
            st = os.stat(abs_path)
        except OSError as exc:
            return {"status": "error", "error": str(exc)}
        if st.st_size > self.MAX_FILE_BYTES:
            return {"status": "skipped", "reason": "max_size_exceeded", "path": self._rel_key(abs_path)}

        ext = os.path.splitext(abs_path)[1].lower()
        try:
            with open(abs_path, "rb") as fh:
                raw_bytes = fh.read()
        except OSError as exc:
            return {"status": "error", "error": str(exc)}

        if b"\x00" in raw_bytes[:2048]:
            return {"status": "skipped", "reason": "binary_file", "path": self._rel_key(abs_path)}

        sha = hashlib.sha256(raw_bytes).hexdigest()
        rel_key = self._rel_key(abs_path)

        with self._lock:
            existing = self._files.get(rel_key)
            if not force and existing and existing.get("sha256") == sha:
                return {
                    "status": "unchanged",
                    "path": rel_key,
                    "chunks": len(existing.get("chunk_ids", [])),
                }

            # Eski blokları kaldır
            if existing:
                for old_cid in existing.get("chunk_ids", []):
                    self._chunks.pop(old_cid, None)

            text = raw_bytes.decode("utf-8", errors="replace")
            new_chunks = self._chunk_content(rel_key, ext, text)
            chunk_ids = []
            for ch in new_chunks:
                self._chunks[ch["id"]] = ch
                chunk_ids.append(ch["id"])

            self._files[rel_key] = {
                "path": rel_key,
                "sha256": sha,
                "size": st.st_size,
                "mtime": round(st.st_mtime, 2),
                "ext": ext,
                "chunk_ids": chunk_ids,
            }
            if persist:
                self._rebuild_idf()
                self._save()
            return {"status": "indexed", "path": rel_key, "chunks": len(chunk_ids)}

    def index_directory(
        self,
        directory: Optional[str] = None,
        extensions: Optional[Set[str]] = None,
        max_files: int = 300,
        force: bool = False,
    ) -> Dict[str, Any]:
        """Belirtilen dizini (varsayılan: çalışma alanı) artımlı olarak tarayıp indeksler."""
        t0 = time.perf_counter()
        target_dir = os.path.abspath(directory or self.workspace_root)
        if not os.path.isdir(target_dir):
            return {"status": "error", "error": f"Dizin bulunamadı: {target_dir}"}

        allowed_exts = extensions or DEFAULT_INDEXABLE_EXTS
        indexed_count = 0
        unchanged_count = 0
        skipped_count = 0
        scanned = 0
        seen_rel_paths: Set[str] = set()

        with self._lock:
            for root, dirs, files in os.walk(target_dir):
                dirs[:] = [
                    d for d in sorted(dirs)
                    if d not in DEFAULT_IGNORED_DIRS and not d.startswith(".")
                ]
                for fname in sorted(files):
                    if scanned >= max_files:
                        break
                    ext = os.path.splitext(fname)[1].lower()
                    if ext not in allowed_exts:
                        continue
                    fpath = os.path.join(root, fname)
                    # Kendi indeks dosyasını indeksleme
                    if os.path.abspath(fpath) == self.storage_path:
                        continue
                    scanned += 1
                    seen_rel_paths.add(self._rel_key(fpath))
                    res = self.index_file(fpath, force=force, persist=False)
                    st = res.get("status")
                    if st == "indexed":
                        indexed_count += 1
                    elif st == "unchanged":
                        unchanged_count += 1
                    else:
                        skipped_count += 1
                if scanned >= max_files:
                    break

            # Silinmiş dosyaları temizle (yalnızca target_dir == workspace_root iken)
            removed_count = 0
            if os.path.abspath(target_dir) == self.workspace_root:
                stale_keys = [k for k in list(self._files.keys()) if k not in seen_rel_paths]
                for k in stale_keys:
                    info = self._files.pop(k, {})
                    for cid in info.get("chunk_ids", []):
                        self._chunks.pop(cid, None)
                    removed_count += 1

            self._rebuild_idf()
            self._save()
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return {
                "status": "success",
                "directory": target_dir,
                "scanned_files": scanned,
                "indexed_files": indexed_count,
                "unchanged_files": unchanged_count,
                "skipped_files": skipped_count,
                "removed_files": removed_count,
                "total_files": len(self._files),
                "total_chunks": len(self._chunks),
                "vocab_size": len(self._idf),
                "elapsed_ms": elapsed_ms,
            }

    # ------------------------------------------------------------------
    # Hibrit BM25 + Trigram Semantik Arama
    # ------------------------------------------------------------------
    def query(
        self,
        query_text: str,
        top_k: int = 5,
        ext_filter: Optional[str] = None,
        path_prefix: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Okapi BM25 + 3-gram karakter benzerliği ile en ilgili kod/belge bloklarını döndürür."""
        q_raw = str(query_text or "").strip()
        if not q_raw:
            return []
        q_tokens = self.tokenize(q_raw)
        q_norm = self.normalize_text(q_raw)
        q_trigrams = self._trigrams(q_norm)
        ext_f = ext_filter.lower().strip() if ext_filter else None
        if ext_f and not ext_f.startswith("."):
            ext_f = "." + ext_f
        prefix_f = path_prefix.replace("\\", "/").lower().strip() if path_prefix else None

        with self._lock:
            if not self._chunks:
                return []
            scored: List[Tuple[float, Dict[str, Any]]] = []
            for ch in self._chunks.values():
                if ext_f and ch.get("ext") != ext_f:
                    continue
                if prefix_f and not ch.get("path", "").lower().startswith(prefix_f):
                    continue

                tf: Dict[str, int] = ch.get("tf", {})
                doc_len = max(1, int(ch.get("length", 1)))
                bm25 = 0.0
                matched_terms: List[str] = []

                for term in q_tokens:
                    freq = tf.get(term, 0)
                    if freq <= 0:
                        continue
                    matched_terms.append(term)
                    idf = self._idf.get(term, 0.25)
                    num = freq * (self.BM25_K1 + 1.0)
                    den = freq + self.BM25_K1 * (1.0 - self.BM25_B + self.BM25_B * (doc_len / self._avg_chunk_len))
                    bm25 += idf * (num / den)

                # Tam ifade eşleşmesi veya trigram benzerliği bonusu
                ch_norm = self.normalize_text(ch.get("text", "")[:1200])
                phrase_bonus = 2.0 if (len(q_norm) >= 4 and q_norm in ch_norm) else 0.0

                trigram_bonus = 0.0
                if q_trigrams and (bm25 > 0.0 or phrase_bonus > 0.0 or len(q_tokens) <= 2):
                    ch_tri = self._trigrams(ch_norm[:600])
                    if ch_tri:
                        overlap = len(q_trigrams & ch_tri) / float(len(q_trigrams))
                        trigram_bonus = overlap * 1.25

                score = bm25 + phrase_bonus + trigram_bonus
                if score > 0.25:
                    scored.append((score, {
                        "chunk_id": ch["id"],
                        "path": ch["path"],
                        "ext": ch["ext"],
                        "start_line": ch["start_line"],
                        "end_line": ch["end_line"],
                        "score": round(score, 4),
                        "matched_terms": sorted(set(matched_terms)),
                        "snippet": ch["text"][:600],
                    }))

            scored.sort(key=lambda item: item[0], reverse=True)
            lim = max(1, min(25, int(top_k)))
            return [item[1] for item in scored[:lim]]

    def build_context_block(self, query_text: str, top_k: int = 3, max_chars: int = 2400) -> str:
        """LLM sistem bağlamına enjekte edilebilecek kompakt RAG kanıt bloğu oluşturur."""
        hits = self.query(query_text, top_k=top_k)
        if not hits:
            return ""
        parts = ["[YEREL ÇALIŞMA ALANI RAG KANITLARI]"]
        total_len = len(parts[0])
        for hit in hits:
            entry = (
                f"\n--- {hit['path']} (Satır {hit['start_line']}-{hit['end_line']}, Skor: {hit['score']}) ---\n"
                f"{hit['snippet']}"
            )
            if total_len + len(entry) > max_chars:
                break
            parts.append(entry)
            total_len += len(entry)
        return "\n".join(parts)

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            by_ext: Dict[str, int] = {}
            total_bytes = 0
            for info in self._files.values():
                ext = info.get("ext", "") or "other"
                by_ext[ext] = by_ext.get(ext, 0) + 1
                total_bytes += int(info.get("size", 0))
            return {
                "workspace_root": self.workspace_root,
                "storage_path": self.storage_path,
                "total_files": len(self._files),
                "total_chunks": len(self._chunks),
                "vocab_size": len(self._idf),
                "total_indexed_bytes": total_bytes,
                "by_extension": by_ext,
                "last_indexed_at": self._last_indexed_at,
            }

    def clear(self) -> Dict[str, Any]:
        with self._lock:
            self._files = {}
            self._chunks = {}
            self._idf = {}
            self._avg_chunk_len = 1.0
            self._save()
            return {"status": "cleared", "total_files": 0, "total_chunks": 0}
