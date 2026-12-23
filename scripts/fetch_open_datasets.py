#!/usr/bin/env python3
"""
KAM v4.2 Açık Kaynak Veri Seti Çekici & Korpus Doğrulayıcı.
Wikipedia (TR/EN), arXiv Araştırma Makaleleri, CISA KEV Tehdit İstihbaratı,
1000-kare fizik tabanlı İHA telemetrisi ve 40-imzalı genişletilmiş eBPF
anomali kataloğunu SHA-256 doğrulamalı olarak `data/corpus/` dizinine çeker.
"""

import argparse
import json
import os
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_PY_DIR = os.path.join(_ROOT, "python")
if _PY_DIR not in sys.path:
    sys.path.insert(0, _PY_DIR)

from kam.benchmark_suite import KamBenchmarkSuite
from kam.corpus_search import KamCorpusIntelligence
from kam.data_harvester import ALLOWED_SOURCES, KamOpenDataHarvester

DATASETS_SOURCE = [
    {
        "name": "Turkish-Capitals-and-Geography",
        "description": "Türkiye şehirleri, başkent ve coğrafi bilgi kümesi",
        "records": [
            {"q": "Türkiye'nin başkenti neresidir?", "a": "Ankara", "k": ["türkiye", "başkent", "ankara", "tr", "turkiye", "neresi"]},
            {"q": "Fransa'nın başkenti neresidir?", "a": "Paris", "k": ["fransa", "başkent", "paris"]},
            {"q": "Almanya'nın başkenti neresidir?", "a": "Berlin", "k": ["almanya", "başkent", "berlin"]},
            {"q": "Azerbaycan'ın başkenti neresidir?", "a": "Bakü", "k": ["azerbaycan", "başkent", "bakü", "baku"]},
            {"q": "Japonya'nın başkenti neresidir?", "a": "Tokyo", "k": ["japonya", "başkent", "tokyo"]},
            {"q": "Türkiye'nin en kalabalık şehri neresidir?", "a": "İstanbul", "k": ["türkiye", "kalabalık", "istanbul", "şehir"]},
        ],
    },
    {
        "name": "Edge-AI-and-Embedded-Core",
        "description": "Uç yapay zeka, C++, eBPF ve sibernetik bilgi kümesi",
        "records": [
            {"q": "KAM motoru nedir?", "a": "KAM; uç donanımlar için %100 yerel, bilişsel ve kendi kendini iyileştiren otonom sistem motorudur.", "k": ["kam", "nedir", "motor"]},
            {"q": "Karl Friston kimdir?", "a": "Karl Friston, Serbest Enerji Prensibi ve Aktif Çıkarım kuramını geliştiren dünyaca ünlü teorik nörobilimci ve sibernetikçidir.", "k": ["karl", "friston", "kimdir", "serbest", "enerji"]},
            {"q": "eBPF ne işe yarar?", "a": "eBPF, Linux çekirdeğine dinamik kancalar (hooks) atarak çekirdek seviyesi telemetriyi sıfır gecikmeyle toplamaya yarar.", "k": ["ebpf", "ne", "yarar", "kernel", "çekirdek"]},
        ],
    },
]


def fetch_and_merge():
    """Geriye dönük uyumlu temel Türkçe soru-cevap veri seti birleştiricisi."""
    data_dir = os.path.join(_ROOT, "data")
    os.makedirs(data_dir, exist_ok=True)
    out_file = os.path.join(data_dir, "turkish_knowledge_dataset.json")

    existing_entries = []
    if os.path.exists(out_file):
        with open(out_file, "r", encoding="utf-8") as f:
            try:
                data = json.load(f)
                existing_entries = data.get("entries", [])
            except Exception:
                existing_entries = []

    total_added = 0
    for ds in DATASETS_SOURCE:
        for r in ds["records"]:
            entry = {"keywords": r["k"], "question": r["q"], "answer": r["a"]}
            if not any(e.get("question") == r["q"] for e in existing_entries):
                existing_entries.append(entry)
                total_added += 1

    payload = {
        "dataset_name": "KAM-Open-Knowledge-TR-Universal",
        "total_records": len(existing_entries),
        "language": "tr",
        "entries": existing_entries,
    }
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    return {"added": total_added, "total": len(existing_entries), "path": out_file}


def main():
    parser = argparse.ArgumentParser(
        description="KAM v4.2 Açık Kaynak Veri Çekici, Doğrulayıcı & Benchmark"
    )
    parser.add_argument("--all", action="store_true", help="6 açık veri kaynağının tamamını çek")
    parser.add_argument(
        "--sources",
        type=str,
        default="",
        help=f"Virgülle ayrılmış kaynak listesi ({', '.join(ALLOWED_SOURCES)})",
    )
    parser.add_argument("--verify", action="store_true", help="SHA-256 korpus bütünlüğünü doğrula")
    parser.add_argument("--stats", action="store_true", help="Korpus istatistiklerini göster")
    parser.add_argument("--benchmark", action="store_true", help="KAM v4.2 nicel benchmark paketini çalıştır")
    args = parser.parse_args()

    harvester = KamOpenDataHarvester(corpus_dir=os.path.join(_ROOT, "data", "corpus"))
    no_flags = not any([args.all, args.sources, args.verify, args.stats, args.benchmark])

    print("=" * 68)
    print("  KAM v4.2 EGEMEN AÇIK VERİ ÇEKİCİ & KORPUS İSTİHBARAT MERKEZİ")
    print("=" * 68)

    if args.all or args.sources or no_flags:
        core_res = fetch_and_merge()
        print(f"  [TEMEL] turkish_knowledge_dataset.json -> +{core_res['added']} yeni / {core_res['total']} toplam")

        selected = None
        if args.sources:
            selected = [s.strip() for s in args.sources.split(",") if s.strip()]
        res = harvester.harvest_all(
            sources=selected,
            progress_cb=lambda msg: print(f"  • {msg}"),
        )
        print(f"\n  [DURUM] {res['status'].upper()} | Süre: {res['elapsed_ms']} ms")
        for item in res["results"]:
            kb = item["size_bytes"] / 1024.0
            print(f"    ✓ {item['key']:15s} -> {item['filename']:36s} | {item['record_count']:4d} kayıt | {kb:7.1f} KB")
        for err in res["errors"]:
            print(f"    ! HATA {err['source']}: {err['error']}")
        m = res["manifest"]
        print(
            f"\n  [MANİFEST] {m['total_datasets']} veri kümesi | "
            f"{m['total_records']} toplam kayıt | {m['total_bytes'] / 1024.0:.1f} KB"
        )

    if args.verify or no_flags:
        ver = harvester.verify_corpus_integrity()
        print(
            f"\n  [DOĞRULAMA] {ver['status'].upper()} | "
            f"Başarılı: {ver['verified_count']} | Hatalı: {ver['failed_count']} | "
            f"Kayıt: {ver['total_records']}"
        )

    if args.stats:
        ci = KamCorpusIntelligence(corpus_dir=harvester.corpus_dir)
        print("\n" + json.dumps(ci.get_stats(), ensure_ascii=False, indent=2))

    if args.benchmark:
        suite = KamBenchmarkSuite(corpus_dir=harvester.corpus_dir)
        rep = suite.run_all(save_report=True)
        print(
            f"\n  [BENCHMARK] Bileşik Skor: {rep['composite_score']}/100 | "
            f"Süre: {rep['total_duration_ms']} ms"
        )
        bm = rep["benchmarks"]
        print(f"    • Telemetri F1 : {bm['telemetry_replay']['f1_score']} ({bm['telemetry_replay']['frames_evaluated']} kare)")
        print(f"    • Korpus BM25  : %{bm['corpus_retrieval']['hit_rate_pct']} isabet ({bm['corpus_retrieval']['avg_query_ms']} ms ort.)")
        print(f"    • Liquid-MoE   : {bm['liquid_moe_throughput']['inferences_per_sec']} çıkarım/sn")
        print(f"    • Kalkan       : %{bm['safety_shield']['block_rate_pct']} engel | %{bm['safety_shield']['false_positive_rate_pct']} yanlış pozitif")
        print(f"    • Rapor        : {rep.get('saved_to', '')}")

    print("=" * 68)


if __name__ == "__main__":
    main()
