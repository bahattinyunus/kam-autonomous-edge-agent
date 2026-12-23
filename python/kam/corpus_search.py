"""
KAM v4.2 Multi-Domain Open-Data Corpus Intelligence (KamCorpusIntelligence)

Thread-safe Okapi BM25 inverted-index search & analytics engine over ``data/corpus/``.
Kept cleanly separate from ``LocalKnowledgeEngine`` so curated core IDF invariants stay intact.
"""

from __future__ import annotations

import json
import math
import os
import re
import threading
import time
from typing import Any, Dict, List, Optional, Tuple


_TR_MAP = str.maketrans({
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

_STOPWORDS = frozenset({
    "ve", "ile", "bir", "bu", "su", "icin", "olan", "olarak", "gibi", "daha",
    "cok", "nedir", "kimdir", "nasil", "neden", "hangi", "ne", "ise", "yarar",
    "the", "and", "for", "that", "this", "with", "from", "are", "was", "were",
    "have", "has", "had", "into", "about", "what", "which", "their", "how",
})


class KamCorpusIntelligence:
    """Thread-safe Okapi BM25 inverted-index search over harvested open-data corpora."""

    _BM25_K1 = 1.5
    _BM25_B = 0.75

    def __init__(self, corpus_dir: Optional[str] = None):
        default_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.corpus_dir = os.path.abspath(
            corpus_dir or os.path.join(default_root, "data", "corpus")
        )
        self._lock = threading.RLock()
        self._docs: List[Dict[str, Any]] = []
        self._postings: Dict[str, List[Tuple[int, float]]] = {}
        self._doc_lens: List[float] = []
        self._avg_doc_len: float = 1.0
        self._idf: Dict[str, float] = {}
        self._domain_counts: Dict[str, int] = {}
        self._cve_entries: List[Dict[str, Any]] = []
        self._ebpf_entries: List[Dict[str, Any]] = []
        self._paper_entries: List[Dict[str, Any]] = []
        self._telemetry_payload: Dict[str, Any] = {}
        self._manifest: Dict[str, Any] = {}
        self._loaded_at: str = ""
        self.reload()

    @staticmethod
    def normalize(text: str) -> str:
        if not text:
            return ""
        s = str(text).translate(_TR_MAP).lower().replace("\u0307", "")
        s = s.replace("c++20", "cpp20").replace("c++", "cpp")
        s = re.sub(r"[^\w\s\-]", " ", s)
        # Keep hyphenated CVE identifiers searchable as both whole and split tokens
        return " ".join(s.split())

    @classmethod
    def _tokenize(cls, text: str) -> List[str]:
        norm = cls.normalize(text)
        if not norm:
            return []
        tokens: List[str] = []
        for raw in norm.split():
            if len(raw) < 2 or raw in _STOPWORDS:
                continue
            tokens.append(raw)
            if "-" in raw:
                for part in raw.split("-"):
                    if len(part) >= 2 and part not in _STOPWORDS:
                        tokens.append(part)
        return tokens

    def _read_json(self, filename: str) -> Optional[Dict[str, Any]]:
        path = os.path.join(self.corpus_dir, filename)
        if not os.path.isfile(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def reload(self) -> Dict[str, Any]:
        with self._lock:
            self._docs = []
            self._postings = {}
            self._doc_lens = []
            self._idf = {}
            self._domain_counts = {}
            self._cve_entries = []
            self._ebpf_entries = []
            self._paper_entries = []
            self._telemetry_payload = {}
            self._manifest = self._read_json("corpus_manifest.json") or {}

            def _add_doc(
                domain: str,
                doc_id: str,
                title: str,
                snippet: str,
                url: str,
                category: str,
                keywords: List[str],
                meta: Dict[str, Any],
                body_full: str,
            ) -> None:
                idx = len(self._docs)
                tf: Dict[str, float] = {}
                for tok in self._tokenize(f"{doc_id} {title}"):
                    tf[tok] = tf.get(tok, 0.0) + 3.0
                for kw in keywords:
                    for tok in self._tokenize(kw):
                        tf[tok] = tf.get(tok, 0.0) + 2.0
                for tok in self._tokenize(body_full):
                    tf[tok] = tf.get(tok, 0.0) + 1.0

                dlen = max(1.0, sum(tf.values()))
                self._doc_lens.append(dlen)
                for tok, weight in tf.items():
                    self._postings.setdefault(tok, []).append((idx, weight))

                self._docs.append({
                    "id": doc_id,
                    "domain": domain,
                    "title": title,
                    "snippet": snippet,
                    "url": url,
                    "category": category,
                    "keywords": keywords,
                    "meta": meta,
                })
                self._domain_counts[domain] = self._domain_counts.get(domain, 0) + 1

            # 1. Turkish Wikipedia
            wiki_tr = self._read_json("wiki_tr_encyclopedia.json")
            if wiki_tr:
                for e in wiki_tr.get("entries", []):
                    extract = str(e.get("extract", ""))
                    _add_doc(
                        domain="wiki_tr",
                        doc_id=str(e.get("id", "")),
                        title=str(e.get("title", "")),
                        snippet=extract[:420],
                        url=str(e.get("url", "")),
                        category=str(e.get("category", "general")),
                        keywords=list(e.get("keywords", [])),
                        meta={"lang": "tr", "description": e.get("description", "")},
                        body_full=f"{e.get('description', '')} {extract}",
                    )

            # 2. English Wikipedia
            wiki_en = self._read_json("wiki_en_technical.json")
            if wiki_en:
                for e in wiki_en.get("entries", []):
                    extract = str(e.get("extract", ""))
                    _add_doc(
                        domain="wiki_en",
                        doc_id=str(e.get("id", "")),
                        title=str(e.get("title", "")),
                        snippet=extract[:420],
                        url=str(e.get("url", "")),
                        category=str(e.get("category", "technical")),
                        keywords=list(e.get("keywords", [])),
                        meta={"lang": "en", "description": e.get("description", "")},
                        body_full=f"{e.get('description', '')} {extract}",
                    )

            # 3. arXiv research papers
            arxiv = self._read_json("arxiv_research_papers.json")
            if arxiv:
                for e in arxiv.get("entries", []):
                    self._paper_entries.append(e)
                    abstract = str(e.get("abstract", ""))
                    authors_str = ", ".join(e.get("authors", [])[:4])
                    _add_doc(
                        domain="arxiv",
                        doc_id=str(e.get("arxiv_id", "")),
                        title=str(e.get("title", "")),
                        snippet=abstract[:420],
                        url=str(e.get("url", "")),
                        category=str(e.get("domain", "research")),
                        keywords=list(e.get("keywords", [])),
                        meta={
                            "arxiv_id": e.get("arxiv_id", ""),
                            "published": e.get("published", ""),
                            "authors": e.get("authors", []),
                            "pdf_url": e.get("pdf_url", ""),
                            "categories": e.get("categories", []),
                        },
                        body_full=f"{authors_str} {e.get('domain', '')} {abstract}",
                    )

            # 4. CISA KEV threat intelligence
            cisa = self._read_json("cisa_kev_threats.json")
            if cisa:
                for e in cisa.get("entries", []):
                    self._cve_entries.append(e)
                    title = f"{e.get('cve_id', '')}: {e.get('vendor', '')} {e.get('product', '')} — {e.get('name', '')}".strip()
                    desc = str(e.get("description", ""))
                    _add_doc(
                        domain="cisa_kev",
                        doc_id=str(e.get("cve_id", "")),
                        title=title,
                        snippet=desc[:420],
                        url=f"https://nvd.nist.gov/vuln/detail/{e.get('cve_id', '')}",
                        category="ransomware" if str(e.get("ransomware_use", "")).lower() == "known" else "kev",
                        keywords=list(e.get("keywords", [])),
                        meta={
                            "cve_id": e.get("cve_id", ""),
                            "vendor": e.get("vendor", ""),
                            "product": e.get("product", ""),
                            "date_added": e.get("date_added", ""),
                            "ransomware_use": e.get("ransomware_use", "Unknown"),
                            "required_action": e.get("required_action", ""),
                        },
                        body_full=f"{e.get('vendor', '')} {e.get('product', '')} {desc} {e.get('required_action', '')}",
                    )

            # 5. Extended eBPF anomaly catalog
            ebpf = self._read_json("ebpf_anomaly_catalog_extended.json")
            if ebpf:
                for e in ebpf.get("entries", []):
                    self._ebpf_entries.append(e)
                    desc = str(e.get("description", ""))
                    sig = str(e.get("signature", ""))
                    _add_doc(
                        domain="ebpf_catalog",
                        doc_id=str(e.get("id", "")),
                        title=f"{e.get('id', '')} — {sig}",
                        snippet=desc[:420],
                        url="",
                        category=str(e.get("category", "kernel")),
                        keywords=list(e.get("keywords", [])),
                        meta={
                            "severity": e.get("severity", "MEDIUM"),
                            "cvss_score": e.get("cvss_score", 0.0),
                            "hook_type": e.get("hook_type", ""),
                            "mitre_technique": e.get("mitre_technique", ""),
                            "jit_cpp_template": e.get("jit_cpp_template", ""),
                            "recommended_action": e.get("recommended_action", ""),
                        },
                        body_full=f"{e.get('hook_type', '')} {sig} {e.get('recommended_action', '')} {e.get('jit_cpp_template', '')} {desc}",
                    )

            # 6. UAV telemetry benchmark (loaded for analytics)
            self._telemetry_payload = self._read_json("uav_telemetry_1000frames.json") or {}

            n_docs = len(self._docs)
            self._avg_doc_len = max(1.0, sum(self._doc_lens) / float(n_docs)) if n_docs else 1.0
            self._idf = {
                tok: math.log(1.0 + (n_docs - len(plist) + 0.5) / (len(plist) + 0.5))
                for tok, plist in self._postings.items()
            }
            self._loaded_at = time.strftime("%Y-%m-%d %H:%M:%S")
            return self.get_stats()

    def search(
        self,
        query: str,
        domain: str = "all",
        category: Optional[str] = None,
        top_k: int = 5,
    ) -> List[Dict[str, Any]]:
        tokens = self._tokenize(query)
        if not tokens:
            return []
        dom_filter = str(domain or "all").strip().lower()
        cat_filter = str(category or "").strip().lower() if category else ""
        scores: Dict[int, float] = {}

        with self._lock:
            if not self._docs:
                return []
            unique_tokens = list(dict.fromkeys(tokens))
            for tok in unique_tokens:
                plist = self._postings.get(tok)
                if not plist:
                    continue
                idf = self._idf.get(tok, 0.0)
                for doc_idx, tf in plist:
                    doc = self._docs[doc_idx]
                    if dom_filter and dom_filter != "all" and doc["domain"] != dom_filter:
                        continue
                    if cat_filter and doc["category"].lower() != cat_filter:
                        continue
                    dl = self._doc_lens[doc_idx]
                    norm_dl = 1.0 - self._BM25_B + self._BM25_B * (dl / self._avg_doc_len)
                    bm25 = idf * ((tf * (self._BM25_K1 + 1.0)) / (tf + self._BM25_K1 * norm_dl))
                    scores[doc_idx] = scores.get(doc_idx, 0.0) + bm25

            ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)[:max(1, int(top_k))]
            out: List[Dict[str, Any]] = []
            for doc_idx, sc in ranked:
                doc = self._docs[doc_idx]
                out.append({
                    "id": doc["id"],
                    "domain": doc["domain"],
                    "title": doc["title"],
                    "category": doc["category"],
                    "score": round(sc, 4),
                    "snippet": doc["snippet"],
                    "url": doc["url"],
                    "meta": doc["meta"],
                })
            return out

    def lookup_cve(
        self,
        query: str = "",
        ransomware_only: bool = False,
        limit: int = 15,
    ) -> Dict[str, Any]:
        max_n = max(1, min(100, int(limit or 15)))
        with self._lock:
            if query.strip():
                hits = self.search(query, domain="cisa_kev", top_k=max_n * 2)
                by_id = {c["cve_id"]: c for c in self._cve_entries}
                matched = []
                for h in hits:
                    item = by_id.get(h["id"])
                    if not item:
                        continue
                    if ransomware_only and str(item.get("ransomware_use", "")).lower() != "known":
                        continue
                    rec = dict(item)
                    rec["score"] = h["score"]
                    matched.append(rec)
                    if len(matched) >= max_n:
                        break
            else:
                matched = []
                for item in self._cve_entries:
                    if ransomware_only and str(item.get("ransomware_use", "")).lower() != "known":
                        continue
                    matched.append(item)
                    if len(matched) >= max_n:
                        break
            return {
                "status": "success",
                "query": query,
                "ransomware_only": bool(ransomware_only),
                "total_catalog_cves": len(self._cve_entries),
                "total_matches": len(matched),
                "cves": matched,
            }

    def search_papers(
        self,
        query: str,
        domain_tag: Optional[str] = None,
        top_k: int = 5,
    ) -> List[Dict[str, Any]]:
        return self.search(query, domain="arxiv", category=domain_tag, top_k=top_k)

    def search_ebpf_anomalies(
        self,
        query: str = "",
        severity: Optional[str] = None,
        limit: int = 15,
    ) -> Dict[str, Any]:
        max_n = max(1, min(100, int(limit or 15)))
        sev_filter = str(severity or "").strip().upper() if severity else ""
        with self._lock:
            if query.strip():
                hits = self.search(query, domain="ebpf_catalog", top_k=max_n * 2)
                by_id = {a["id"]: a for a in self._ebpf_entries}
                matched = []
                for h in hits:
                    item = by_id.get(h["id"])
                    if not item:
                        continue
                    if sev_filter and item.get("severity", "").upper() != sev_filter:
                        continue
                    rec = dict(item)
                    rec["score"] = h["score"]
                    matched.append(rec)
                    if len(matched) >= max_n:
                        break
            else:
                matched = []
                for item in self._ebpf_entries:
                    if sev_filter and item.get("severity", "").upper() != sev_filter:
                        continue
                    matched.append(item)
                    if len(matched) >= max_n:
                        break
            return {
                "status": "success",
                "query": query,
                "severity": sev_filter or "ALL",
                "total_catalog_signatures": len(self._ebpf_entries),
                "total_matches": len(matched),
                "anomalies": matched,
            }

    def analyze_telemetry_benchmark(self) -> Dict[str, Any]:
        with self._lock:
            frames = self._telemetry_payload.get("entries", [])
            if not frames:
                return {
                    "status": "empty",
                    "total_frames": 0,
                    "scenarios": {},
                }
            by_sc: Dict[str, List[Dict[str, Any]]] = {}
            anom_count = 0
            for f in frames:
                sc = str(f.get("scenario", "UNKNOWN"))
                by_sc.setdefault(sc, []).append(f)
                if f.get("is_anomaly"):
                    anom_count += 1

            summary: Dict[str, Dict[str, Any]] = {}
            for sc, items in by_sc.items():
                n = len(items)
                ents = [float(x.get("shannon_entropy", 0.0)) for x in items]
                vfes = [float(x.get("free_energy_score", 0.0)) for x in items]
                temps = [float(x.get("npu_temp_celsius", 0.0)) for x in items]
                summary[sc] = {
                    "frames": n,
                    "is_anomaly": bool(items[0].get("is_anomaly", False)),
                    "mean_entropy": round(sum(ents) / n, 4),
                    "max_entropy": round(max(ents), 4),
                    "mean_vfe": round(sum(vfes) / n, 4),
                    "max_vfe": round(max(vfes), 4),
                    "mean_npu_temp_c": round(sum(temps) / n, 2),
                    "recommended_jit_patch": items[0].get("recommended_jit_patch", "none"),
                }

            return {
                "status": "success",
                "dataset_name": self._telemetry_payload.get("dataset_name", ""),
                "sampling_rate_hz": self._telemetry_payload.get("sampling_rate_hz", 50),
                "total_frames": len(frames),
                "anomaly_frames": anom_count,
                "normal_frames": len(frames) - anom_count,
                "anomaly_ratio_pct": round((anom_count / len(frames)) * 100.0, 2),
                "scenario_count": len(summary),
                "scenarios": summary,
            }

    def build_rag_context(
        self,
        query: str,
        domain: str = "all",
        top_k: int = 3,
        max_chars: int = 2400,
    ) -> str:
        hits = self.search(query, domain=domain, top_k=top_k)
        if not hits:
            return ""
        lines = ["[KAM AÇIK VERİ KORPUSU BAĞLAMI]"]
        total_len = len(lines[0])
        for h in hits:
            block = f"- [{h['domain']}] {h['title']} (skor={h['score']}): {h['snippet']}"
            if total_len + len(block) > max_chars:
                break
            lines.append(block)
            total_len += len(block)
        return "\n".join(lines)

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "status": "ready" if self._docs else "empty",
                "corpus_dir": self.corpus_dir,
                "loaded_at": self._loaded_at,
                "total_indexed_docs": len(self._docs),
                "vocab_size": len(self._idf),
                "domain_counts": dict(sorted(self._domain_counts.items())),
                "telemetry_frames": len(self._telemetry_payload.get("entries", [])),
                "manifest_total_records": int(self._manifest.get("total_records", 0)),
                "manifest_total_bytes": int(self._manifest.get("total_bytes", 0)),
                "manifest_version": self._manifest.get("version", ""),
            }
