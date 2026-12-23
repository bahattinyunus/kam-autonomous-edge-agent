"""KAM v4.2 Threat Intelligence Plugin — CISA KEV & Extended eBPF Anomaly Lookup."""

from typing import Any, Dict

from kam.corpus_search import KamCorpusIntelligence

PLUGIN_META = {
    "name": "threat_intel",
    "description": "CISA KEV aktif istismar edilen zafiyetler ve 40-imzalı genişletilmiş Linux eBPF anomali kataloğu sorgulama eklentisi.",
    "version": "1.0.0",
    "parameters": {
        "mode": "summary | cve | ebpf (varsayılan: summary)",
        "query": "Opsiyonel arama terimi (CVE ID, ürün, kprobe, vb.)",
        "ransomware_only": "Sadece fidye yazılımı ilişkili CVE'ler (bool)",
        "severity": "eBPF şiddet filtresi (LOW|MEDIUM|HIGH|CRITICAL|FATAL)",
        "limit": "Maksimum sonuç sayısı (varsayılan: 10)",
    },
}


def run(args: Dict[str, Any]) -> Dict[str, Any]:
    mode = str((args or {}).get("mode", "summary")).strip().lower()
    query = str((args or {}).get("query", "")).strip()
    ransomware_only = bool((args or {}).get("ransomware_only", False))
    severity = (args or {}).get("severity") or None
    limit = int((args or {}).get("limit", 10) or 10)

    intel = KamCorpusIntelligence()
    if mode == "cve":
        return intel.lookup_cve(query=query, ransomware_only=ransomware_only, limit=limit)
    if mode == "ebpf":
        return intel.search_ebpf_anomalies(query=query, severity=severity, limit=limit)

    cve_res = intel.lookup_cve(query=query, ransomware_only=ransomware_only, limit=min(5, limit))
    ebpf_res = intel.search_ebpf_anomalies(query=query, severity=severity, limit=min(5, limit))
    return {
        "status": "success",
        "mode": "summary",
        "total_catalog_cves": cve_res["total_catalog_cves"],
        "total_ebpf_signatures": ebpf_res["total_catalog_signatures"],
        "sample_cves": cve_res["cves"],
        "sample_ebpf_anomalies": ebpf_res["anomalies"],
    }
