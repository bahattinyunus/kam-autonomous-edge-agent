"""
KAM v4.2 Sovereign Open-Data Harvester (KamOpenDataHarvester)

Stdlib-only, polite, concurrent open-data harvester that pulls verified
multi-domain corpora into ``data/corpus/`` with SHA-256 manifest tracking:
  1. Turkish Wikipedia REST v1 summaries  -> wiki_tr_encyclopedia.json
  2. English Wikipedia REST v1 summaries  -> wiki_en_technical.json
  3. arXiv Atom API research papers       -> arxiv_research_papers.json
  4. CISA KEV threat intelligence feed    -> cisa_kev_threats.json
  5. 1,000-frame physics UAV telemetry    -> uav_telemetry_1000frames.json
  6. 40-signature extended eBPF catalog   -> ebpf_anomaly_catalog_extended.json
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import math
import os
import random
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any, Callable, Dict, List, Optional, Tuple


USER_AGENT = "KAM-Sovereign-OS/4.2 (https://github.com/bahattinyunus/kam)"

ALLOWED_SOURCES = (
    "wiki_tr",
    "wiki_en",
    "arxiv",
    "cisa_kev",
    "uav_telemetry",
    "ebpf_catalog",
)

_TR_LOWER_MAP = str.maketrans({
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
    "cok", "kadar", "sonra", "once", "veya", "hem", "ama", "fakat", "ancak",
    "the", "and", "for", "that", "this", "with", "from", "are", "was", "were",
    "have", "has", "had", "into", "about", "which", "their", "they", "been",
    "also", "more", "than", "such", "can", "used", "using", "based", "over",
    "between", "when", "where", "while", "through", "after", "under", "its",
    "his", "her", "who", "not", "but", "our", "out", "all", "one", "two",
    "tarafindan", "uzerinde", "icerisinde", "arasinda", "hakkinda", "yapilan",
    "kullanilan", "bilinen", "turkiye", "nin", "nun", "den", "dan", "dir",
})

# Curated Turkish Wikipedia topics: (title, category)
WIKI_TR_TOPICS: List[Tuple[str, str]] = [
    # Türkiye Coğrafya, Tarih, Bilim İnsanları & Kültür
    ("Ankara", "turkiye_kultur"),
    ("İstanbul", "turkiye_kultur"),
    ("İzmir", "turkiye_kultur"),
    ("Bursa", "turkiye_kultur"),
    ("Antalya", "turkiye_kultur"),
    ("Konya", "turkiye_kultur"),
    ("Trabzon", "turkiye_kultur"),
    ("Erzurum", "turkiye_kultur"),
    ("Gaziantep", "turkiye_kultur"),
    ("Eskişehir", "turkiye_kultur"),
    ("Kayseri", "turkiye_kultur"),
    ("Çanakkale", "turkiye_kultur"),
    ("Mustafa Kemal Atatürk", "turkiye_kultur"),
    ("Türkiye Büyük Millet Meclisi", "turkiye_kultur"),
    ("Cahit Arf", "turkiye_bilim"),
    ("Aziz Sancar", "turkiye_bilim"),
    ("Feza Gürsey", "turkiye_bilim"),
    ("Ali Kuşçu", "turkiye_bilim"),
    ("İbn-i Sina", "turkiye_bilim"),
    ("Farabi", "turkiye_bilim"),
    ("Harezmi", "turkiye_bilim"),
    ("Dede Korkut", "turkiye_kultur"),
    ("Orhun Yazıtları", "turkiye_kultur"),
    ("Göktürk Kağanlığı", "turkiye_kultur"),
    ("Türk Dil Kurumu", "turkiye_kultur"),
    ("TÜBİTAK", "turkiye_bilim"),
    ("Orta Doğu Teknik Üniversitesi", "turkiye_bilim"),
    ("İstanbul Teknik Üniversitesi", "turkiye_bilim"),
    # Türk Savunma & Havacılık
    ("Bayraktar TB2", "turk_savunma"),
    ("Bayraktar Akıncı", "turk_savunma"),
    ("Bayraktar Kızılelma", "turk_savunma"),
    ("TUSAŞ Anka", "turk_savunma"),
    ("TUSAŞ Aksungur", "turk_savunma"),
    ("TUSAŞ Kaan", "turk_savunma"),
    ("TUSAŞ Hürjet", "turk_savunma"),
    ("TUSAŞ Gökbey", "turk_savunma"),
    ("TCG Anadolu", "turk_savunma"),
    ("ASELSAN", "turk_savunma"),
    ("ROKETSAN", "turk_savunma"),
    ("HAVELSAN", "turk_savunma"),
    ("STM (şirket)", "turk_savunma"),
    ("Baykar", "turk_savunma"),
    ("TUSAŞ", "turk_savunma"),
    ("Hisar (hava savunma sistemi)", "turk_savunma"),
    ("Siper (hava savunma sistemi)", "turk_savunma"),
    ("Koral (elektronik harp sistemi)", "turk_savunma"),
    ("Bayraktar TB3", "turk_savunma"),
    ("ATMACA (füze)", "turk_savunma"),
    ("SOM (füze)", "turk_savunma"),
    ("T-129 Atak", "turk_savunma"),
    ("MİLGEM", "turk_savunma"),
    ("Altay (tank)", "turk_savunma"),
    ("Göktürk-1", "turk_savunma"),
    ("Göktürk-2", "turk_savunma"),
    ("Türksat", "turk_savunma"),
    # Yapay Zekâ, Matematik, Fizik & Sibernetik
    ("Yapay zekâ", "yapay_zeka_mat"),
    ("Makine öğrenimi", "yapay_zeka_mat"),
    ("Derin öğrenme", "yapay_zeka_mat"),
    ("Yapay sinir ağı", "yapay_zeka_mat"),
    ("Büyük dil modeli", "yapay_zeka_mat"),
    ("Transformer (makine öğrenimi modeli)", "yapay_zeka_mat"),
    ("Pekiştirmeli öğrenme", "yapay_zeka_mat"),
    ("Doğal dil işleme", "yapay_zeka_mat"),
    ("Bilgisayarlı görü", "yapay_zeka_mat"),
    ("Bayes teoremi", "yapay_zeka_mat"),
    ("Bilgi teorisi", "yapay_zeka_mat"),
    ("Entropi", "yapay_zeka_mat"),
    ("Kalman filtresi", "yapay_zeka_mat"),
    ("Kontrol teorisi", "yapay_zeka_mat"),
    ("Oyun teorisi", "yapay_zeka_mat"),
    ("Diferansiyel denklem", "yapay_zeka_mat"),
    ("Doğrusal cebir", "yapay_zeka_mat"),
    ("Kuantum mekaniği", "yapay_zeka_mat"),
    ("Sibernetik", "yapay_zeka_mat"),
    ("Nörobilim", "yapay_zeka_mat"),
    ("Termodinamik", "yapay_zeka_mat"),
    ("Kriptografi", "yapay_zeka_mat"),
    ("Kuantum hesaplama", "yapay_zeka_mat"),
    ("İstatistik", "yapay_zeka_mat"),
    ("Olasılık kuramı", "yapay_zeka_mat"),
    ("Optimizasyon", "yapay_zeka_mat"),
    ("Fourier dönüşümü", "yapay_zeka_mat"),
    ("Bilgisayar bilimi", "yapay_zeka_mat"),
    ("Algoritma", "yapay_zeka_mat"),
    # Bilgisayar Bilimleri, Sistem, Çekirdek & Siber Güvenlik
    ("Linux", "sistem_siber"),
    ("Linux çekirdeği", "sistem_siber"),
    ("C++", "sistem_siber"),
    ("Python", "sistem_siber"),
    ("Rust (programlama dili)", "sistem_siber"),
    ("İşletim sistemi", "sistem_siber"),
    ("Bilgisayar ağı", "sistem_siber"),
    ("TCP/IP", "sistem_siber"),
    ("Siber güvenlik", "sistem_siber"),
    ("Güvenlik duvarı", "sistem_siber"),
    ("Şifreleme", "sistem_siber"),
    ("Blokzincir", "sistem_siber"),
    ("Dağıtık hesaplama", "sistem_siber"),
    ("Gerçek zamanlı işletim sistemi", "sistem_siber"),
    ("Gömülü sistem", "sistem_siber"),
    ("FPGA", "sistem_siber"),
    ("GPU", "sistem_siber"),
    ("CUDA", "sistem_siber"),
    ("RISC-V", "sistem_siber"),
    ("Docker (yazılım)", "sistem_siber"),
    ("Kubernetes", "sistem_siber"),
    ("WebAssembly", "sistem_siber"),
    ("Git", "sistem_siber"),
    ("Derleyici", "sistem_siber"),
    ("Bellek yönetimi", "sistem_siber"),
    ("Paralel hesaplama", "sistem_siber"),
    # Havacılık, Uzay, Radar & Haberleşme
    ("İnsansız hava aracı", "havacilik_radar"),
    ("Elektronik harp", "havacilik_radar"),
    ("Radar", "havacilik_radar"),
    ("Lidar", "havacilik_radar"),
    ("GPS", "havacilik_radar"),
    ("Ataletsel seyrüsefer sistemi", "havacilik_radar"),
    ("Yazılım tanımlı radyo", "havacilik_radar"),
    ("Aerodinamik", "havacilik_radar"),
    ("Otopilot", "havacilik_radar"),
    ("Yapay uydu", "havacilik_radar"),
    ("Lazer", "havacilik_radar"),
    ("Fiber optik", "havacilik_radar"),
    ("Radyo dalgaları", "havacilik_radar"),
    ("Anten", "havacilik_radar"),
    ("Telemetri", "havacilik_radar"),
    ("Sensör", "havacilik_radar"),
    ("Jiroskop", "havacilik_radar"),
    ("İvmeölçer", "havacilik_radar"),
    ("Barometre", "havacilik_radar"),
    ("Roket", "havacilik_radar"),
    ("Yörünge mekaniği", "havacilik_radar"),
    ("Sinyal işleme", "havacilik_radar"),
]

# Curated English Wikipedia technical topics: (title, category)
WIKI_EN_TOPICS: List[Tuple[str, str]] = [
    ("Free energy principle", "active_inference"),
    ("Active inference", "active_inference"),
    ("Karl Friston", "active_inference"),
    ("Markov blanket", "active_inference"),
    ("Lyapunov stability", "control_math"),
    ("Control-Lyapunov function", "control_math"),
    ("Control barrier function", "control_math"),
    ("Hamilton–Jacobi–Bellman equation", "control_math"),
    ("Differential game", "control_math"),
    ("Proportional navigation", "aerospace_nav"),
    ("Extended Kalman filter", "control_math"),
    ("Unscented Kalman filter", "control_math"),
    ("Particle filter", "control_math"),
    ("Simultaneous localization and mapping", "aerospace_nav"),
    ("Inertial navigation system", "aerospace_nav"),
    ("Terrain contour matching", "aerospace_nav"),
    ("Dead reckoning", "aerospace_nav"),
    ("Moore–Penrose inverse", "control_math"),
    ("Runge–Kutta methods", "control_math"),
    ("Neural ordinary differential equation", "ai_models"),
    ("State-space representation", "control_math"),
    ("Mamba (deep learning architecture)", "ai_models"),
    ("Mixture of experts", "ai_models"),
    ("Transformer (deep learning architecture)", "ai_models"),
    ("Speculative decoding", "ai_models"),
    ("Quantization (signal processing)", "ai_models"),
    ("Retrieval-augmented generation", "ai_models"),
    ("Okapi BM25", "ai_models"),
    ("EBPF", "kernel_ebpf"),
    ("XDP (Linux)", "kernel_ebpf"),
    ("Linux kernel", "kernel_ebpf"),
    ("Just-in-time compilation", "kernel_ebpf"),
    ("Memory pool", "kernel_ebpf"),
    ("Lock-free programming", "kernel_ebpf"),
    ("Ring buffer", "kernel_ebpf"),
    ("CAN bus", "embedded_hw"),
    ("Software-defined radio", "ew_rf"),
    ("Frequency-hopping spread spectrum", "ew_rf"),
    ("Electronic warfare", "ew_rf"),
    ("Electronic countermeasure", "ew_rf"),
    ("Digital radio frequency memory", "ew_rf"),
    ("Low-probability-of-intercept radar", "ew_rf"),
    ("Radar cross-section", "ew_rf"),
    ("Free-space optical communication", "ew_rf"),
    ("Byzantine fault", "security_pqc"),
    ("Raft (algorithm)", "security_pqc"),
    ("Post-quantum cryptography", "security_pqc"),
    ("Kyber", "security_pqc"),
    ("ML-DSA", "security_pqc"),
    ("SHA-3", "security_pqc"),
    ("Hamming code", "embedded_hw"),
    ("Error correction code", "embedded_hw"),
    ("Triple modular redundancy", "embedded_hw"),
    ("Single-event upset", "embedded_hw"),
    ("Zero trust security model", "security_pqc"),
    ("ATT&CK", "security_pqc"),
    ("Model Context Protocol", "ai_models"),
    ("Intelligent agent", "ai_models"),
    ("Cyber-physical system", "aerospace_nav"),
    ("Swarm robotics", "aerospace_nav"),
    ("Unmanned aerial vehicle", "aerospace_nav"),
    ("Loitering munition", "aerospace_nav"),
    ("Fly-by-wire", "aerospace_nav"),
    ("Sensor fusion", "aerospace_nav"),
    ("Dubins path", "aerospace_nav"),
    ("Rapidly exploring random tree", "aerospace_nav"),
    ("A* search algorithm", "control_math"),
    ("CUDA", "embedded_hw"),
    ("SIMD", "embedded_hw"),
    ("WebAssembly", "kernel_ebpf"),
]

ARXIV_QUERIES: List[Tuple[str, str]] = [
    ("active_inference", 'all:"active inference" OR all:"free energy principle"'),
    ("liquid_ssm", '(all:"liquid neural" OR all:"state space model" OR all:"Mamba") AND cat:cs.LG'),
    ("bitnet_edge", 'all:"BitNet" OR all:"1.58-bit" OR all:"ternary quantization"'),
    ("cbf_uav", 'all:"control barrier function" AND (all:UAV OR all:autonomous)'),
    ("ebpf_security", 'all:"eBPF" AND (cat:cs.OS OR cat:cs.CR OR cat:cs.NI)'),
    ("pqc_byzantine", 'all:"ML-KEM" OR (all:"Byzantine" AND all:"swarm")'),
]

_HIGH_INTEREST_KEV_TOKENS = (
    "linux", "kernel", "firmware", "cisco", "ivanti", "microsoft", "apple",
    "vmware", "fortinet", "openssl", "router", "firewall", "vpn", "openssh",
    "sudo", "apache", "nginx", "chromium", "android", "qualcomm", "intel",
)


def _normalize_text(text: str) -> str:
    s = str(text or "").translate(_TR_LOWER_MAP).lower().replace("\u0307", "")
    s = s.replace("c++20", "cpp20").replace("c++", "cpp")
    s = re.sub(r"[^\w\s]", " ", s)
    return " ".join(s.split())


def _extract_keywords(title: str, body: str, max_kw: int = 12) -> List[str]:
    counts: Dict[str, int] = {}
    for tok in _normalize_text(title).split():
        if len(tok) >= 2 and tok not in _STOPWORDS:
            counts[tok] = counts.get(tok, 0) + 4
    for tok in _normalize_text(body[:600]).split():
        if len(tok) >= 3 and tok not in _STOPWORDS:
            counts[tok] = counts.get(tok, 0) + 1
    ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return [k for k, _ in ordered[:max_kw]]


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class KamOpenDataHarvester:
    """Thread-safe, stdlib-only multi-source open-data harvester for KAM v4.2."""

    def __init__(self, corpus_dir: Optional[str] = None, timeout: float = 12.0):
        default_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.corpus_dir = os.path.abspath(
            corpus_dir or os.path.join(default_root, "data", "corpus")
        )
        self.timeout = float(timeout)
        self._lock = threading.RLock()
        self.manifest_path = os.path.join(self.corpus_dir, "corpus_manifest.json")

    def _atomic_write_json(self, filename: str, payload: Dict[str, Any]) -> Tuple[str, int, str]:
        with self._lock:
            os.makedirs(self.corpus_dir, exist_ok=True)
            target = os.path.join(self.corpus_dir, filename)
            tmp = f"{target}.tmp.{os.getpid()}.{threading.get_ident()}"
            raw = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
            with open(tmp, "wb") as fh:
                fh.write(raw)
            os.replace(tmp, target)
            sha = hashlib.sha256(raw).hexdigest()
            return target, len(raw), sha

    def _http_get(self, url: str, accept: str = "application/json") -> bytes:
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": accept,
        }
        last_err: Optional[Exception] = None
        for attempt in range(2):
            try:
                req = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return resp.read()
            except urllib.error.HTTPError as exc:
                if exc.code in (404, 410):
                    raise
                last_err = exc
            except Exception as exc:
                last_err = exc
            if attempt == 0:
                time.sleep(0.35)
        raise last_err if last_err else RuntimeError(f"Failed GET {url}")

    # ------------------------------------------------------------------
    # 1 & 2. Wikipedia REST v1 Summary Harvesters (TR & EN)
    # ------------------------------------------------------------------
    @staticmethod
    def _parse_wiki_summary(raw_bytes: bytes, lang: str, fallback_title: str, category: str) -> Optional[Dict[str, Any]]:
        data = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(data, dict):
            return None
        if data.get("type") == "disambiguation":
            return None
        extract = str(data.get("extract") or "").strip()
        if len(extract) < 60:
            return None
        title = str(data.get("title") or fallback_title).strip()
        description = str(data.get("description") or "").strip()
        page_url = (
            data.get("content_urls", {})
            .get("desktop", {})
            .get("page", "")
            or f"https://{lang}.wikipedia.org/wiki/{urllib.parse.quote(title.replace(' ', '_'))}"
        )
        rec_id = f"wiki_{lang}_{hashlib.sha1(title.encode('utf-8')).hexdigest()[:10]}"
        return {
            "id": rec_id,
            "title": title,
            "category": category,
            "description": description,
            "extract": extract[:1800],
            "url": page_url,
            "keywords": _extract_keywords(title, f"{description} {extract}"),
            "lang": lang,
            "fetched_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }

    def _fetch_wikipedia(
        self,
        lang: str,
        topics: List[Tuple[str, str]],
        filename: str,
        dataset_name: str,
        max_workers: int = 6,
    ) -> Dict[str, Any]:
        records: List[Dict[str, Any]] = []
        skipped = 0
        seen_titles = set()

        def _fetch_one(item: Tuple[str, str]) -> Optional[Dict[str, Any]]:
            title, category = item
            encoded = urllib.parse.quote(title.replace(" ", "_"), safe="")
            url = f"https://{lang}.wikipedia.org/api/rest_v1/page/summary/{encoded}"
            try:
                raw = self._http_get(url, accept="application/json")
                return self._parse_wiki_summary(raw, lang, title, category)
            except Exception:
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, max_workers)) as pool:
            for rec in pool.map(_fetch_one, topics):
                if rec is None:
                    skipped += 1
                    continue
                norm_t = _normalize_text(rec["title"])
                if norm_t in seen_titles:
                    continue
                seen_titles.add(norm_t)
                records.append(rec)

        records.sort(key=lambda r: (r["category"], r["title"]))
        payload = {
            "dataset_name": dataset_name,
            "version": "4.2",
            "source_url": f"https://{lang}.wikipedia.org/api/rest_v1/page/summary/",
            "license": "CC BY-SA 4.0",
            "language": lang,
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "total_records": len(records),
            "skipped_count": skipped,
            "entries": records,
        }
        path, size_bytes, sha = self._atomic_write_json(filename, payload)
        return {
            "key": f"wiki_{lang}",
            "filename": filename,
            "path": path,
            "source_name": f"Wikipedia ({lang.upper()}) REST v1",
            "source_url": payload["source_url"],
            "license": payload["license"],
            "record_count": len(records),
            "skipped_count": skipped,
            "size_bytes": size_bytes,
            "sha256": sha,
            "updated_at": payload["updated_at"],
        }

    def fetch_wikipedia_tr(
        self,
        topics: Optional[List[Tuple[str, str]]] = None,
        max_workers: int = 6,
    ) -> Dict[str, Any]:
        return self._fetch_wikipedia(
            lang="tr",
            topics=topics if topics is not None else WIKI_TR_TOPICS,
            filename="wiki_tr_encyclopedia.json",
            dataset_name="KAM-Wiki-TR-Encyclopedia-v4.2",
            max_workers=max_workers,
        )

    def fetch_wikipedia_en(
        self,
        topics: Optional[List[Tuple[str, str]]] = None,
        max_workers: int = 6,
    ) -> Dict[str, Any]:
        return self._fetch_wikipedia(
            lang="en",
            topics=topics if topics is not None else WIKI_EN_TOPICS,
            filename="wiki_en_technical.json",
            dataset_name="KAM-Wiki-EN-Technical-v4.2",
            max_workers=max_workers,
        )

    # ------------------------------------------------------------------
    # 3. arXiv Atom XML Research Paper Harvester
    # ------------------------------------------------------------------
    @staticmethod
    def _parse_arxiv_atom(xml_bytes: bytes, domain: str) -> List[Dict[str, Any]]:
        ns = {"atom": "http://www.w3.org/2005/Atom"}
        root = ET.fromstring(xml_bytes)
        papers: List[Dict[str, Any]] = []
        for entry in root.findall("atom:entry", ns):
            raw_id = (entry.findtext("atom:id", "", ns) or "").strip()
            if not raw_id:
                continue
            arxiv_id = raw_id.rsplit("/", 1)[-1]
            title = " ".join((entry.findtext("atom:title", "", ns) or "").split())
            abstract = " ".join((entry.findtext("atom:summary", "", ns) or "").split())
            published = (entry.findtext("atom:published", "", ns) or "").strip()[:10]
            if not title or len(abstract) < 40:
                continue
            authors = []
            for author_el in entry.findall("atom:author", ns)[:8]:
                name = (author_el.findtext("atom:name", "", ns) or "").strip()
                if name:
                    authors.append(name)
            categories = []
            for cat_el in entry.findall("atom:category", ns)[:6]:
                term = cat_el.attrib.get("term", "").strip()
                if term:
                    categories.append(term)
            pdf_url = ""
            for link_el in entry.findall("atom:link", ns):
                if link_el.attrib.get("title") == "pdf" or link_el.attrib.get("type") == "application/pdf":
                    pdf_url = link_el.attrib.get("href", "")
                    break
            if not pdf_url:
                pdf_url = f"https://arxiv.org/pdf/{arxiv_id}"
            papers.append({
                "arxiv_id": arxiv_id,
                "title": title,
                "authors": authors,
                "published": published,
                "domain": domain,
                "categories": categories,
                "abstract": abstract[:1200],
                "url": raw_id,
                "pdf_url": pdf_url,
                "keywords": _extract_keywords(title, abstract),
            })
        return papers

    def fetch_arxiv_papers(
        self,
        queries: Optional[List[Tuple[str, str]]] = None,
        max_per_query: int = 25,
    ) -> Dict[str, Any]:
        q_list = queries if queries is not None else ARXIV_QUERIES
        by_id: Dict[str, Dict[str, Any]] = {}
        for idx, (domain, search_expr) in enumerate(q_list):
            encoded = urllib.parse.quote(search_expr, safe="")
            url = (
                f"https://export.arxiv.org/api/query?search_query={encoded}"
                f"&start=0&max_results={int(max_per_query)}&sortBy=relevance&sortOrder=descending"
            )
            try:
                raw = self._http_get(url, accept="application/atom+xml")
                for paper in self._parse_arxiv_atom(raw, domain):
                    if paper["arxiv_id"] not in by_id:
                        by_id[paper["arxiv_id"]] = paper
            except Exception:
                pass
            if idx < len(q_list) - 1:
                time.sleep(0.4)

        entries = sorted(by_id.values(), key=lambda p: (p["domain"], p["published"]), reverse=True)
        payload = {
            "dataset_name": "KAM-arXiv-Research-Papers-v4.2",
            "version": "4.2",
            "source_url": "https://export.arxiv.org/api/query",
            "license": "arXiv Open Access Metadata",
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "total_records": len(entries),
            "domains": [d for d, _ in q_list],
            "entries": entries,
        }
        path, size_bytes, sha = self._atomic_write_json("arxiv_research_papers.json", payload)
        return {
            "key": "arxiv",
            "filename": "arxiv_research_papers.json",
            "path": path,
            "source_name": "arXiv Research API (Atom XML)",
            "source_url": payload["source_url"],
            "license": payload["license"],
            "record_count": len(entries),
            "size_bytes": size_bytes,
            "sha256": sha,
            "updated_at": payload["updated_at"],
        }

    # ------------------------------------------------------------------
    # 4. CISA KEV Threat Intelligence Harvester
    # ------------------------------------------------------------------
    @staticmethod
    def _parse_cisa_kev(raw_bytes: bytes, limit: int = 300) -> Dict[str, Any]:
        data = json.loads(raw_bytes.decode("utf-8"))
        vulns = data.get("vulnerabilities", []) if isinstance(data, dict) else []
        vulns_sorted = sorted(vulns, key=lambda v: str(v.get("dateAdded", "")), reverse=True)

        selected: List[Dict[str, Any]] = []
        seen_ids = set()

        def _convert(v: Dict[str, Any]) -> Dict[str, Any]:
            cve_id = str(v.get("cveID", "")).strip()
            vendor = str(v.get("vendorProject", "")).strip()
            product = str(v.get("product", "")).strip()
            name = str(v.get("vulnerabilityName", "")).strip()
            desc = str(v.get("shortDescription", "")).strip()
            return {
                "cve_id": cve_id,
                "vendor": vendor,
                "product": product,
                "name": name,
                "date_added": str(v.get("dateAdded", "")).strip(),
                "due_date": str(v.get("dueDate", "")).strip(),
                "description": desc[:900],
                "required_action": str(v.get("requiredAction", "")).strip()[:400],
                "ransomware_use": str(v.get("knownRansomwareCampaignUse", "Unknown")).strip(),
                "cwes": list(v.get("cwes", []))[:6] if isinstance(v.get("cwes"), list) else [],
                "keywords": _extract_keywords(f"{cve_id} {vendor} {product} {name}", desc),
            }

        newest_cap = min(limit, max(1, int(limit * 0.8)))
        for v in vulns_sorted:
            if len(selected) >= newest_cap:
                break
            cid = str(v.get("cveID", "")).strip()
            if cid and cid not in seen_ids:
                seen_ids.add(cid)
                selected.append(_convert(v))

        if len(selected) < limit:
            for v in vulns_sorted:
                if len(selected) >= limit:
                    break
                cid = str(v.get("cveID", "")).strip()
                if not cid or cid in seen_ids:
                    continue
                hay = f"{v.get('vendorProject', '')} {v.get('product', '')} {v.get('vulnerabilityName', '')} {v.get('shortDescription', '')}".lower()
                if any(tok in hay for tok in _HIGH_INTEREST_KEV_TOKENS):
                    seen_ids.add(cid)
                    selected.append(_convert(v))

        return {
            "catalog_version": str(data.get("catalogVersion", "")),
            "date_released": str(data.get("dateReleased", "")),
            "total_in_feed": len(vulns),
            "entries": selected,
        }

    def fetch_cisa_kev(self, limit: int = 300) -> Dict[str, Any]:
        url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        raw = self._http_get(url, accept="application/json")
        parsed = self._parse_cisa_kev(raw, limit=limit)
        payload = {
            "dataset_name": "KAM-CISA-KEV-Threat-Intel-v4.2",
            "version": "4.2",
            "source_url": url,
            "license": "US Public Domain (CISA KEV)",
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "catalog_version": parsed["catalog_version"],
            "date_released": parsed["date_released"],
            "total_in_feed": parsed["total_in_feed"],
            "total_records": len(parsed["entries"]),
            "entries": parsed["entries"],
        }
        path, size_bytes, sha = self._atomic_write_json("cisa_kev_threats.json", payload)
        return {
            "key": "cisa_kev",
            "filename": "cisa_kev_threats.json",
            "path": path,
            "source_name": "CISA Known Exploited Vulnerabilities (KEV)",
            "source_url": url,
            "license": payload["license"],
            "record_count": len(parsed["entries"]),
            "total_in_feed": parsed["total_in_feed"],
            "size_bytes": size_bytes,
            "sha256": sha,
            "updated_at": payload["updated_at"],
        }

    # ------------------------------------------------------------------
    # 5. Deterministic 1,000-Frame Multi-Crisis UAV Telemetry Benchmark
    # ------------------------------------------------------------------
    def generate_uav_telemetry_benchmark(
        self,
        total_frames: int = 1000,
        seed: int = 42,
    ) -> Dict[str, Any]:
        rng = random.Random(seed)
        phases = [
            # (phase_id, scenario, label, is_anomaly, patch, uart_rx, drop, rssi, temp, entropy, vfe, cpu, alt, speed, freq)
            (0, "STABLE_CRUISE", "STABLE_CRUISE", False, "none", 11520, 0.005, -66.0, 48.0, 0.04, 0.09, 28.0, 240.0, 34.0, 868.1),
            (1, "UART_CUT", "CRITICAL_UART_FAILURE", True, "sdr_fallback_node.cpp", 85, 0.94, -71.0, 56.0, 0.87, 1.88, 62.0, 238.0, 33.5, 868.1),
            (2, "EW_JAMMING", "EW_BROADBAND_JAMMING", True, "ew_fhss_hopper.cpp", 2100, 0.68, -97.5, 63.0, 0.82, 1.72, 74.0, 235.0, 35.0, 869.7),
            (3, "THERMAL_SPIKE", "NPU_THERMAL_RUNAWAY_92C", True, "thermal_vision_fallback.cpp", 10800, 0.04, -67.0, 92.4, 0.71, 1.45, 96.0, 232.0, 32.0, 868.3),
            (4, "CAN_SPOOF", "CAN_BUS_INJECTION_0X1BA", True, "can_firewall_filter.cpp", 9400, 0.14, -68.5, 61.0, 0.79, 1.66, 81.0, 230.0, 31.2, 868.3),
            (5, "GNSS_SPOOF", "GNSS_SPOOF_MAHALANOBIS_ALARM", True, "gnss_optical_flow_ekf.cpp", 11100, 0.03, -69.0, 54.0, 0.76, 1.58, 66.0, 228.0, 33.0, 868.5),
            (6, "SWARM_LOSS", "SWARM_LEADER_HEARTBEAT_LOST", True, "swarm_raft_leader_handover.cpp", 6400, 0.32, -82.0, 57.0, 0.68, 1.38, 58.0, 226.0, 32.5, 868.9),
            (7, "EW_RADAR_THREAT", "LPI_RADAR_17_4GHZ_LOCK", True, "ew_drfm_responder.cpp", 10400, 0.06, -91.0, 68.0, 0.84, 1.79, 84.0, 195.0, 38.0, 869.2),
            (8, "CBF_ENVELOPE_BREACH", "CBF_SAFETY_BARRIER_VIOLATION", True, "cbf_safety_shield.cpp", 11200, 0.02, -67.5, 58.0, 0.73, 1.52, 72.0, 18.0, 16.5, 868.5),
            (9, "INTENT_C2_MISSION", "C2_DAG_MULTI_ASSET_ACTIVE", False, "c2_task_executor.cpp", 11350, 0.01, -65.0, 52.0, 0.14, 0.24, 49.0, 180.0, 36.0, 868.7),
            (10, "BYZANTINE_ATTACK", "BYZANTINE_SWARM_JS_DIVERGENCE", True, "byzantine_pqc_guard.cpp", 8800, 0.22, -79.0, 64.0, 0.81, 1.71, 79.0, 210.0, 34.0, 869.1),
            (11, "TRN_TERRAIN_LOCK", "GPS_DENIED_TRN_CORRECTION", False, "trn_tercom_navigator.cpp", 11400, 0.01, -64.0, 51.0, 0.12, 0.21, 44.0, 145.0, 34.5, 868.1),
            (12, "ACTUATOR_JAM", "LEFT_ELEVON_STUCK_0_22RAD", True, "actuator_mixer_reconfig.cpp", 10900, 0.03, -68.0, 60.0, 0.78, 1.62, 76.0, 165.0, 29.0, 868.4),
            (13, "EMCON_FSO_SWITCH", "EMCON_ZERO_RF_FSO_1550NM", False, "fso_laser_mesh_link.cpp", 11500, 0.005, -59.0, 49.5, 0.09, 0.16, 38.0, 200.0, 35.0, 0.0),
            (14, "RADIATION_SEU", "EDAC_BIT19_SEU_FLIP_DETECTED", True, "radiation_tmr_scrubber.cpp", 9900, 0.08, -70.0, 66.0, 0.86, 1.85, 88.0, 260.0, 36.0, 868.6),
            (15, "SAM_MISSILE_LOCK", "HYPERSONIC_SAM_PN_CLOSING_980MPS", True, "hji_evasion_maneuver.cpp", 10200, 0.07, -94.0, 77.0, 0.93, 2.08, 94.0, 120.0, 58.0, 869.9),
        ]

        # Ensure ~35% normal/stable cruise frames and all 15 crisis phases well represented
        base_normal = max(1, int(total_frames * 0.25))
        rem = total_frames - base_normal
        other_phases = phases[1:]
        per_phase = rem // len(other_phases)
        extra = rem - per_phase * len(other_phases)

        schedule: List[Tuple[Any, ...]] = [phases[0]] * base_normal
        for i, p in enumerate(other_phases):
            cnt = per_phase + (1 if i < extra else 0)
            schedule.extend([p] * cnt)

        frames: List[Dict[str, Any]] = []
        battery = 98.5
        for idx, ph in enumerate(schedule):
            (
                phase_id, scenario, label, is_anom, patch,
                uart_rx, drop, rssi, temp, ent, vfe, cpu, alt, speed, freq
            ) = ph
            t_ms = idx * 20  # 50 Hz
            battery = max(11.5, battery - (0.045 if is_anom else 0.022) + rng.uniform(-0.005, 0.005))
            ent_val = max(0.01, min(0.99, ent + rng.gauss(0.0, 0.022 if is_anom else 0.012)))
            vfe_val = max(0.02, vfe + rng.gauss(0.0, 0.06 if is_anom else 0.02))
            temp_val = max(35.0, min(102.0, temp + rng.gauss(0.0, 0.9)))
            drop_val = max(0.0, min(1.0, drop + rng.gauss(0.0, 0.018 if is_anom else 0.004)))
            lyap_v = round(0.5 * (ent_val ** 2) + 0.35 * (vfe_val ** 2), 4)
            imu_scale = 2.4 if is_anom else 0.14
            gyro_scale = 0.65 if is_anom else 0.04

            frames.append({
                "timestamp_ms": t_ms,
                "phase_id": phase_id,
                "scenario": scenario,
                "uart_rx_bytes_sec": max(0, int(uart_rx + rng.gauss(0.0, 180.0 if uart_rx > 500 else 30.0))),
                "uart_drop_rate": round(drop_val, 4),
                "sdr_frequency_mhz": freq,
                "sdr_rssi_dbm": round(rssi + rng.gauss(0.0, 1.4), 2),
                "imu_accel_x": round(rng.gauss(0.0, imu_scale), 3),
                "imu_accel_y": round(rng.gauss(0.0, imu_scale), 3),
                "imu_accel_z": round(9.81 + rng.gauss(0.0, imu_scale), 3),
                "imu_gyro_x": round(rng.gauss(0.0, gyro_scale), 4),
                "imu_gyro_y": round(rng.gauss(0.0, gyro_scale), 4),
                "imu_gyro_z": round(rng.gauss(0.0, gyro_scale), 4),
                "altitude_m": round(max(5.0, alt + math.sin(idx * 0.08) * 3.2 + rng.gauss(0.0, 0.7)), 2),
                "airspeed_mps": round(max(0.0, speed + rng.gauss(0.0, 0.8)), 2),
                "battery_pct": round(battery, 2),
                "npu_temp_celsius": round(temp_val, 2),
                "cpu_load_percent": round(max(5.0, min(100.0, cpu + rng.gauss(0.0, 2.5))), 2),
                "shannon_entropy": round(ent_val, 4),
                "free_energy_score": round(vfe_val, 4),
                "lyapunov_v": lyap_v,
                "is_anomaly": bool(is_anom),
                "ground_truth_label": label,
                "recommended_jit_patch": patch,
            })

        anomaly_frames = sum(1 for f in frames if f["is_anomaly"])
        payload = {
            "dataset_name": "KAM-UAV-MultiCrisis-Telemetry-1000-v4.2",
            "version": "4.2",
            "license": "Apache-2.0 (Synthetic Physics Benchmark)",
            "seed": seed,
            "sampling_rate_hz": 50,
            "total_records": len(frames),
            "anomaly_frames": anomaly_frames,
            "normal_frames": len(frames) - anomaly_frames,
            "scenario_count": len(phases),
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "entries": frames,
        }
        path, size_bytes, sha = self._atomic_write_json("uav_telemetry_1000frames.json", payload)
        return {
            "key": "uav_telemetry",
            "filename": "uav_telemetry_1000frames.json",
            "path": path,
            "source_name": "KAM Physics-Grounded UAV Telemetry (1000 Frames)",
            "source_url": "local://kam/physics_telemetry_generator",
            "license": payload["license"],
            "record_count": len(frames),
            "size_bytes": size_bytes,
            "sha256": sha,
            "updated_at": payload["updated_at"],
        }

    # ------------------------------------------------------------------
    # 6. Extended 40-Signature eBPF Kernel & Security Anomaly Catalog
    # ------------------------------------------------------------------
    def generate_ebpf_anomaly_catalog(self) -> Dict[str, Any]:
        raw_sigs: List[Tuple[str, str, str, str, str, float, str, str, str, str]] = [
            # uart_io (5)
            ("ERR_UART_FD_LEAK_001", "uart_io", "tracepoint/syscalls/sys_exit_close", "EBADF / Socket descriptor unmapped on UART-2", "CRITICAL", 8.6, "T1498", "SDR_FREQUENCY_HOPPING_FALLBACK", "sdr_fallback_node.cpp", "Primary UART-2 telemetry file descriptor closed unexpectedly; switch to 868MHz FHSS SDR link."),
            ("ERR_UART_RING_OVERFLOW_002", "uart_io", "kprobe/tty_buffer_request_room", "TTY RX ring overrun > 2048 dropped bytes/s", "HIGH", 7.1, "T1499", "ENABLE_DMA_UART_BURST", "uart_dma_reconfig.cpp", "Interrupt latency caused serial RX FIFO buffer overflow during high-rate MAVLink burst."),
            ("ERR_UART_BAUD_DRIFT_003", "uart_io", "tracepoint/irq/irq_handler_entry", "Framing error rate > 12% on /dev/ttyAMA1", "MEDIUM", 5.8, "T1565", "AUTOTUNE_SERIAL_BAUD", "uart_baud_tuner.cpp", "Clock skew or thermal oscillator drift degrading UART frame synchronization."),
            ("ERR_SPI_IMU_STALL_004", "uart_io", "kprobe/spi_sync_complete", "IMU SPI transaction timeout > 4ms", "CRITICAL", 8.9, "T1499", "SWITCH_BACKUP_IMU_BUS", "imu_redundant_bus.cpp", "Primary inertial measurement unit stopped responding on SPI-0; promote secondary IMU."),
            ("ERR_I2C_BARO_NACK_005", "uart_io", "tracepoint/i2c/i2c_result", "Barometer I2C repeated NACK (-EREMOTEIO)", "HIGH", 6.8, "T1499", "FUSE_OPTICAL_ALT_FALLBACK", "baro_i2c_recover.cpp", "Altitude sensor I2C bus locked low; initiate 9-clock recovery and fuse radar/optical altimetry."),
            # can_bus (5)
            ("ERR_CAN_INJECTION_SPOOF_006", "can_bus", "kprobe/can_rx_dispatch", "CAN-ID 0x1BA flood > 5000 fps", "CRITICAL", 9.1, "T0836", "IN_MEMORY_CAN_FIREWALL_FILTER", "can_firewall_filter.cpp", "Unauthorized engine/actuator command injection detected on SocketCAN interface."),
            ("ERR_CAN_BUS_OFF_007", "can_bus", "tracepoint/can/can_state_change", "CAN controller entered BUS-OFF (TEC >= 256)", "FATAL", 9.3, "T0814", "RESET_CAN_AND_ISOLATE_NODE", "can_busoff_recover.cpp", "Repeated transmit errors forced CAN-0 offline; isolate faulty node and re-arm transceiver."),
            ("ERR_CAN_DLC_MISMATCH_008", "can_bus", "xdp/can_ingress_filter", "CAN frame DLC length anomaly vs DBC schema", "HIGH", 7.6, "T0855", "QUARANTINE_MALFORMED_FRAME", "can_dlc_validator.cpp", "Frame payload length violated vehicle DBC contract indicating spoofing or corruption."),
            ("ERR_CAN_REPLAY_ENTROPY_009", "can_bus", "kprobe/netif_receive_skb", "Duplicate rolling counter on critical ID 0x0CF", "HIGH", 7.8, "T0856", "ENFORCE_CAN_MAC_CHALLENGE", "can_replay_guard.cpp", "Stale rolling counter signature indicates active replay attack on steering/elevon bus."),
            ("ERR_CAN_ARB_STARVATION_010", "can_bus", "tracepoint/net/net_dev_queue", "Priority ID 0x000 arbitration starvation", "CRITICAL", 8.5, "T0814", "RATE_LIMIT_LOW_PRIO_ID", "can_arb_shaper.cpp", "Attacker saturated CAN bus with dominant 0x000 frames blocking safety-critical control loops."),
            # thermal_power (5)
            ("ERR_THERMAL_THROTTLE_NPU_011", "thermal_power", "tracepoint/thermal/thermal_temperature", "NPU/GPU junction > 90C clock drop 1.2GHz->400MHz", "HIGH", 7.2, "T1499", "DYNAMIC_INT4_AWQ_DOWNSCALE", "thermal_vision_fallback.cpp", "Thermal runaway risk triggered clock throttling; compress inference weights to INT4-AWQ."),
            ("ERR_VRM_BROWNOUT_SAG_012", "thermal_power", "kprobe/regulator_enable", "Supply rail 5V sag below 4.45V under burst", "CRITICAL", 8.2, "T1499", "SHED_NONCRITICAL_PAYLOAD", "power_brownout_shed.cpp", "Transient voltage droop threatens SoC reset; shed auxiliary telemetry/vision cores."),
            ("ERR_BATTERY_CELL_IMBAL_013", "thermal_power", "tracepoint/power/cpu_frequency", "LiPo cell delta > 0.35V during climb", "HIGH", 7.0, "T0836", "ENFORCE_ECO_RTL_PROFILE", "battery_safe_rtl.cpp", "BMS reported dangerous single-cell voltage collapse; clamp max draw and trigger CBF RTL."),
            ("ERR_FAN_TACH_ZERO_014", "thermal_power", "kprobe/hwmon_pwm_write", "Cooling fan tachometer dropped to 0 RPM", "MEDIUM", 5.5, "T1499", "LOWER_TDP_CAP_15W", "thermal_passive_cap.cpp", "Active cooling failure detected; limit TDP envelope to passive safe operating point."),
            ("ERR_CPU_GOVERNOR_LOCK_015", "thermal_power", "tracepoint/power/cpu_idle", "CPU cores stuck at max P-state during idle", "LOW", 4.1, "T1496", "RESTORE_SCHEDUTIL_GOV", "cpu_energy_governor.cpp", "Runaway spinlock or cryptominer-like loop prevented deep C-state entry."),
            # radiation_ecc (5)
            ("ERR_RADIATION_SEU_BITFLIP_016", "radiation_ecc", "raw_tracepoint/edac_mc_event", "ECC single-bit flip (CE) spike > 5/min", "CRITICAL", 8.4, "T1499", "ENABLE_SECDED_TMR_SCRUB", "radiation_tmr_scrubber.cpp", "Cosmic ray/EMP single-event upset detected in DRAM; activate Hamming(72,64) scrubber."),
            ("ERR_ECC_UNCORRECTABLE_017", "radiation_ecc", "tracepoint/ras/mc_event", "ECC uncorrectable double-bit error (UE) L1", "FATAL", 9.4, "T1499", "CORE_ISOLATION_AND_REMAP", "deep_space_recovery_node.cpp", "Double-bit parity mismatch in L1 cache; retire affected page and migrate thread."),
            ("ERR_BITNET_WEIGHT_DRIFT_018", "radiation_ecc", "kprobe/kam_weight_checksum", "Ternary model SHA3-256 mismatch in Bank-B", "CRITICAL", 8.7, "T1565", "TMR_MAJORITY_WEIGHT_VOTE", "radiation_tmr_scrubber.cpp", "Corrupted BitNet b1.58 weight block repaired via 3-bank triple modular redundancy vote."),
            ("ERR_PCIE_AER_REPLAY_019", "radiation_ecc", "tracepoint/ras/aer_event", "PCIe Advanced Error Reporting replay rollover", "HIGH", 6.9, "T1499", "DOWNGRADE_PCIE_GEN3", "pcie_aer_stabilize.cpp", "High-speed GPU/NVMe bus errors under EMI; drop link training speed to stabilize transfers."),
            ("ERR_WATCHDOG_PRETIMEOUT_020", "radiation_ecc", "kprobe/watchdog_ping", "Hardware watchdog pre-timeout < 80ms remaining", "CRITICAL", 8.1, "T1499", "FORCE_SAFE_STATE_CHECKPOINT", "watchdog_checkpoint.cpp", "Main control thread nearly starved hardware watchdog; snapshot telemetry and restart loop."),
            # ew_rf (5)
            ("ERR_EW_NOISE_FLOOR_SPIKE_021", "ew_rf", "kprobe/sdr_fft_frame", "868MHz RF noise floor > -95 dBm broadband", "CRITICAL", 8.3, "T1498", "GOLDEN_RATIO_FHSS_HOP", "ew_fhss_hopper.cpp", "Active jamming saturated primary command channel; execute pseudorandom FHSS evasion."),
            ("ERR_GNSS_MAHALANOBIS_022", "ew_rf", "kprobe/nav_innovation_gate", "GNSS innovation chi-square d_M > 16.0", "CRITICAL", 9.0, "T0856", "ISOLATE_GNSS_OPTICAL_EKF", "gnss_optical_flow_ekf.cpp", "Spoofed satellite ephemeris rejected; transition to 200Hz optical flow + IMU dead reckoning."),
            ("ERR_LPI_RADAR_PDW_LOCK_023", "ew_rf", "kprobe/ew_pdw_stream", "17.4GHz agile LPI radar pulse train detected", "CRITICAL", 8.8, "T1595", "ENGAGE_DRFM_DECOY_PULSE", "ew_drfm_responder.cpp", "Dirichlet PDW classifier flagged hostile tracking radar; synthesize coherent false targets."),
            ("ERR_SIGINT_DF_EXPOSURE_024", "ew_rf", "tracepoint/net/net_dev_xmit", "Hostile ELINT direction-finding risk high", "HIGH", 7.5, "T1040", "SWITCH_EMCON_1550NM_FSO", "fso_laser_mesh_link.cpp", "Silence all RF emitters to 0.0W and maintain swarm mesh over 1550nm SWIR laser link."),
            ("ERR_SDR_LO_UNLOCK_025", "ew_rf", "kprobe/rf_pll_status", "SDR local oscillator PLL lost phase lock", "HIGH", 6.7, "T1499", "RECAL_SDR_SYNTH_BANK", "sdr_pll_relock.cpp", "Loss of synthesizer lock halted RF modulation; switch to backup crystal oscillator bank."),
            # kernel_secops (5)
            ("ERR_SYSCALL_PRIV_ESC_026", "kernel_secops", "tracepoint/syscalls/sys_enter_setuid", "Unexpected UID 0 transition from worker PID", "FATAL", 9.6, "T1068", "SIGKILL_AND_CGROUP_FREEZE", "secops_cred_guard.cpp", "Container or agent helper attempted unauthorized privilege escalation to root credentials."),
            ("ERR_EBPF_MAP_EXFIL_027", "kernel_secops", "kprobe/security_bpf", "Untrusted bpf() load outside signed allowlist", "CRITICAL", 9.2, "T1014", "DENY_BPF_LOAD_AND_AUDIT", "ebpf_verify_gate.cpp", "Unverified eBPF bytecode attempted kernel probe attachment; block via LSM hook."),
            ("ERR_MODULE_UNSIGNED_028", "kernel_secops", "kprobe/load_module", "Unsigned LKM insmod attempt detected", "FATAL", 9.5, "T1547", "BLOCK_LKM_LOCKDOWN", "lkm_signature_shield.cpp", "Kernel rootkit defense blocked loading of an unauthenticated Linux kernel module."),
            ("ERR_EXEC_MEMFD_ANON_029", "kernel_secops", "tracepoint/syscalls/sys_enter_execveat", "Fileless memfd_create execution outside JIT", "HIGH", 8.0, "T1620", "VERIFY_JIT_SHA256_POLICY", "memfd_policy_guard.cpp", "Only KAM AST-verified C++20 JIT objects may execute from anonymous memory descriptors."),
            ("ERR_PTRACE_INJECTION_030", "kernel_secops", "kprobe/security_ptrace_access_check", "Cross-process ptrace PTRACE_POKETEXT attempt", "CRITICAL", 8.8, "T1055", "ENFORCE_YAMA_PTRACE_SCOPE", "ptrace_isolate.cpp", "Detected potential runtime code injection targeting flight-control daemon memory."),
            # memory_dma (5)
            ("ERR_MEM_OOM_PRESSURE_031", "memory_dma", "tracepoint/vmscan/mm_vmscan_direct_reclaim_begin", "PSI memory stall > 40% over 5s window", "HIGH", 7.4, "T1499", "COMPACT_KV_CACHE_INT4", "mem_arena_trim.cpp", "Approaching OOM killer threshold; quantize LLM KV-cache and flush cold RAG buffers."),
            ("ERR_DMA_IOMMU_FAULT_032", "memory_dma", "tracepoint/iommu/io_page_fault", "DMA rogue write outside mapped IOVA region", "CRITICAL", 8.9, "T1200", "REVOKE_PERIPHERAL_DMA", "iommu_dma_fence.cpp", "Malfunctioning or malicious PCIe device attempted out-of-bounds physical memory write."),
            ("ERR_STACK_CANARY_SMASH_033", "memory_dma", "kprobe/__stack_chk_fail", "Stack smashing protector triggered in worker", "FATAL", 9.3, "T1203", "ISOLATE_AND_HOT_PATCH", "stack_guard_recover.cpp", "Buffer overflow detected before return pointer overwrite; halt worker and audit frame."),
            ("ERR_SLAB_DOUBLE_FREE_034", "memory_dma", "kprobe/kmem_cache_free", "SLUB freelist corruption / double-free pattern", "CRITICAL", 8.7, "T1068", "ENABLE_KFENCE_QUARANTINE", "slab_quarantine.cpp", "Kernel heap corruption signature indicates use-after-free exploitation attempt."),
            ("ERR_RINGBUF_PRODUCER_STALL_035", "memory_dma", "kprobe/kam_spsc_push", "Lock-free SPSC ringbuffer full > 200ms", "MEDIUM", 6.0, "T1499", "ADAPTIVE_TELEMETRY_DECIMATE", "ringbuf_decimator.cpp", "User-space consumer fell behind kernel eBPF stream; engage adaptive sampling decimation."),
            # swarm_network (5)
            ("ERR_SWARM_BYZANTINE_JS_036", "swarm_network", "xdp/swarm_mesh_ingress", "Node belief JS-divergence D_JS > 0.18", "CRITICAL", 8.8, "T1565", "QUARANTINE_BYZANTINE_PEER", "byzantine_pqc_guard.cpp", "Compromised swarm member broadcast contradictory state beliefs; exclude from consensus."),
            ("ERR_PQC_KEY_ROTATE_DUE_037", "swarm_network", "kprobe/kam_pqc_handshake", "ML-KEM-768 ephemeral key age exceeded TTL", "MEDIUM", 5.2, "T1557", "ROTATE_KYBER_SESSION_KEY", "pqc_key_rotator.cpp", "Rotate post-quantum session keys to preserve forward secrecy across mesh links."),
            ("ERR_SYN_FLOOD_MESH_038", "swarm_network", "xdp/tcp_syn_guard", "Inbound TCP SYN rate > 15000 pkt/s", "HIGH", 7.7, "T1498", "ACTIVATE_XDP_SYN_COOKIES", "xdp_syn_drop.cpp", "Volumetric DDoS attempt against command gateway dropped at driver level via XDP."),
            ("ERR_TLS_DOWNGRADE_PROBE_039", "swarm_network", "kprobe/tcp_v4_rcv", "Repeated TLS 1.0/1.1 downgrade ClientHello", "MEDIUM", 6.1, "T1557", "DROP_LEGACY_TLS_PEERS", "tls_strict_filter.cpp", "Active downgrade attack attempt blocked; enforce TLS 1.3 / PQC-hybrid ciphers only."),
            ("ERR_ARP_CACHE_POISON_040", "swarm_network", "tracepoint/net/net_dev_queue", "Conflicting MAC/IP ARP reply on ground LAN", "HIGH", 7.4, "T1557", "PIN_STATIC_NEIGHBOR_TABLE", "arp_poison_guard.cpp", "Detected gratuitous ARP spoofing targeting GCS link; pin authenticated neighbor entries."),
        ]

        entries: List[Dict[str, Any]] = []
        for (
            aid, cat, hook, sig, sev, cvss, mitre, action, cpp_tpl, desc
        ) in raw_sigs:
            entries.append({
                "id": aid,
                "category": cat,
                "hook_type": hook,
                "signature": sig,
                "severity": sev,
                "cvss_score": cvss,
                "mitre_technique": mitre,
                "recommended_action": action,
                "jit_cpp_template": cpp_tpl,
                "description": desc,
                "keywords": _extract_keywords(f"{aid} {cat} {sig} {action}", desc),
            })

        payload = {
            "dataset_name": "KAM-Kernel-eBPF-Anomaly-Catalog-Extended-v4.2",
            "version": "4.2",
            "license": "Apache-2.0",
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "total_records": len(entries),
            "categories": sorted({e["category"] for e in entries}),
            "entries": entries,
        }
        path, size_bytes, sha = self._atomic_write_json("ebpf_anomaly_catalog_extended.json", payload)
        return {
            "key": "ebpf_catalog",
            "filename": "ebpf_anomaly_catalog_extended.json",
            "path": path,
            "source_name": "KAM Extended eBPF Kernel Anomaly Catalog",
            "source_url": "local://kam/ebpf_anomaly_catalog",
            "license": payload["license"],
            "record_count": len(entries),
            "size_bytes": size_bytes,
            "sha256": sha,
            "updated_at": payload["updated_at"],
        }

    # ------------------------------------------------------------------
    # Manifest, Orchestration & SHA-256 Integrity Verification
    # ------------------------------------------------------------------
    def _load_existing_manifest(self) -> Dict[str, Any]:
        if not os.path.isfile(self.manifest_path):
            return {"datasets": []}
        try:
            with open(self.manifest_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict) and isinstance(data.get("datasets"), list):
                return data
        except Exception:
            pass
        return {"datasets": []}

    def _update_manifest(self, new_entries: List[Dict[str, Any]]) -> Dict[str, Any]:
        existing = {
            d["key"]: d
            for d in self._load_existing_manifest().get("datasets", [])
            if isinstance(d, dict) and "key" in d
        }
        for item in new_entries:
            existing[item["key"]] = {
                "key": item["key"],
                "filename": item["filename"],
                "source_name": item["source_name"],
                "source_url": item["source_url"],
                "license": item.get("license", "Open Data"),
                "record_count": int(item.get("record_count", 0)),
                "size_bytes": int(item.get("size_bytes", 0)),
                "sha256": item.get("sha256", ""),
                "updated_at": item.get("updated_at", time.strftime("%Y-%m-%d %H:%M:%S")),
            }

        ordered = [existing[k] for k in sorted(existing.keys())]
        manifest = {
            "version": "4.2",
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "total_datasets": len(ordered),
            "total_records": sum(d["record_count"] for d in ordered),
            "total_bytes": sum(d["size_bytes"] for d in ordered),
            "datasets": ordered,
        }
        self._atomic_write_json("corpus_manifest.json", manifest)
        return manifest

    def harvest_all(
        self,
        sources: Optional[List[str]] = None,
        progress_cb: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        selected = list(sources) if sources is not None else list(ALLOWED_SOURCES)
        invalid = [s for s in selected if s not in ALLOWED_SOURCES]
        if invalid:
            raise ValueError(f"Unsupported harvest source(s): {', '.join(invalid)}")

        handlers: Dict[str, Callable[[], Dict[str, Any]]] = {
            "wiki_tr": self.fetch_wikipedia_tr,
            "wiki_en": self.fetch_wikipedia_en,
            "arxiv": self.fetch_arxiv_papers,
            "cisa_kev": self.fetch_cisa_kev,
            "uav_telemetry": self.generate_uav_telemetry_benchmark,
            "ebpf_catalog": self.generate_ebpf_anomaly_catalog,
        }

        t0 = time.perf_counter()
        results: List[Dict[str, Any]] = []
        errors: List[Dict[str, str]] = []
        for src in selected:
            if progress_cb:
                progress_cb(f"Harvesting {src}...")
            try:
                res = handlers[src]()
                results.append(res)
            except Exception as exc:
                errors.append({"source": src, "error": str(exc)})

        manifest = self._update_manifest(results)
        return {
            "status": "success" if not errors else ("partial" if results else "error"),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "harvested_sources": [r["key"] for r in results],
            "errors": errors,
            "results": [
                {
                    "key": r["key"],
                    "filename": r["filename"],
                    "record_count": r["record_count"],
                    "size_bytes": r["size_bytes"],
                }
                for r in results
            ],
            "manifest": manifest,
        }

    def verify_corpus_integrity(self) -> Dict[str, Any]:
        manifest = self._load_existing_manifest()
        datasets = manifest.get("datasets", [])
        if not datasets:
            return {
                "status": "empty",
                "verified_count": 0,
                "failed_count": 0,
                "total_records": 0,
                "datasets": [],
            }

        verified = 0
        failed = 0
        total_records = 0
        checks: List[Dict[str, Any]] = []
        for ds in datasets:
            fname = str(ds.get("filename", ""))
            expected_sha = str(ds.get("sha256", ""))
            full_path = os.path.join(self.corpus_dir, fname)
            entry_check: Dict[str, Any] = {
                "key": ds.get("key", ""),
                "filename": fname,
                "expected_sha256": expected_sha,
                "record_count": int(ds.get("record_count", 0)),
            }
            if not os.path.isfile(full_path):
                entry_check["status"] = "missing"
                entry_check["actual_sha256"] = ""
                failed += 1
            else:
                try:
                    actual_sha = _sha256_file(full_path)
                    with open(full_path, "r", encoding="utf-8") as fh:
                        json.load(fh)
                    entry_check["actual_sha256"] = actual_sha
                    if actual_sha == expected_sha:
                        entry_check["status"] = "ok"
                        verified += 1
                        total_records += entry_check["record_count"]
                    else:
                        with open(full_path, "rb") as bf:
                            raw_bytes = bf.read()
                        lf_sha = hashlib.sha256(raw_bytes.replace(b"\r\n", b"\n")).hexdigest()
                        if lf_sha == expected_sha:
                            entry_check["actual_sha256"] = lf_sha
                            entry_check["line_ending_normalized"] = True
                            entry_check["status"] = "ok"
                            verified += 1
                            total_records += entry_check["record_count"]
                        else:
                            entry_check["status"] = "hash_mismatch"
                            failed += 1
                except Exception as exc:
                    entry_check["status"] = "corrupt_json"
                    entry_check["error"] = str(exc)
                    failed += 1
            checks.append(entry_check)

        return {
            "status": "verified" if failed == 0 else "degraded",
            "verified_count": verified,
            "failed_count": failed,
            "total_records": total_records,
            "datasets": checks,
        }

    def get_corpus_summary(self) -> Dict[str, Any]:
        manifest = self._load_existing_manifest()
        datasets = manifest.get("datasets", [])
        return {
            "corpus_dir": self.corpus_dir,
            "version": manifest.get("version", "4.2"),
            "updated_at": manifest.get("updated_at", ""),
            "total_datasets": len(datasets),
            "total_records": int(manifest.get("total_records", 0)),
            "total_bytes": int(manifest.get("total_bytes", 0)),
            "datasets": datasets,
        }
