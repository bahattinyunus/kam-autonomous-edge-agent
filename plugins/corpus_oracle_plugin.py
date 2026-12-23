"""KAM v4.2 Corpus Oracle Plugin — Multi-Domain Open-Data BM25 Search & Verification."""

from typing import Any, Dict

from kam.corpus_search import KamCorpusIntelligence
from kam.data_harvester import KamOpenDataHarvester

PLUGIN_META = {
    "name": "corpus_oracle",
    "description": "KAM v4.2 çok alanlı açık veri korpusu (Wikipedia TR/EN, arXiv, CISA KEV, eBPF, İHA telemetri) BM25 arama ve SHA-256 doğrulama eklentisi.",
    "version": "1.0.0",
    "parameters": {
        "action": "search | stats | verify | telemetry (varsayılan: stats)",
        "query": "Arama sorgusu (action=search için)",
        "domain": "all | wiki_tr | wiki_en | arxiv | cisa_kev | ebpf_catalog",
        "top_k": "Döndürülecek sonuç sayısı (varsayılan: 5)",
    },
}


def run(args: Dict[str, Any]) -> Dict[str, Any]:
    action = str((args or {}).get("action", "stats")).strip().lower()
    intel = KamCorpusIntelligence()

    if action == "search":
        query = str((args or {}).get("query", "")).strip()
        if not query:
            return {"status": "error", "error": "query parametresi zorunludur."}
        domain = str((args or {}).get("domain", "all")).strip().lower()
        top_k = max(1, min(20, int((args or {}).get("top_k", 5) or 5)))
        hits = intel.search(query, domain=domain, top_k=top_k)
        return {
            "status": "success",
            "query": query,
            "domain": domain,
            "total_hits": len(hits),
            "hits": hits,
        }

    if action == "verify":
        harv = KamOpenDataHarvester()
        return harv.verify_corpus_integrity()

    if action == "telemetry":
        return intel.analyze_telemetry_benchmark()

    return {"status": "success", "stats": intel.get_stats()}
