import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))

from kam.audit_engine import KamSystemDoctor
from kam.autonomous_agent import KamAutonomousAgent
from kam.benchmark_suite import KamBenchmarkSuite
from kam.corpus_search import KamCorpusIntelligence
from kam.data_harvester import KamOpenDataHarvester
from kam.mcp_server import McpServer
from kam.plugin_manager import KamPluginManager
from kam.real_llm import UniversalLLMClient
from kam.web_server import (
    KamEngine,
    KamLiquidFoundationModel,
    KamWebHandler,
    LocalKnowledgeEngine,
    ThreadingHTTPServer,
)


class TestOpenDataHarvester(unittest.TestCase):
    def test_synthetic_generators_manifest_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            harv = KamOpenDataHarvester(corpus_dir=tmp)
            res = harv.harvest_all(sources=["uav_telemetry", "ebpf_catalog"])
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["manifest"]["total_datasets"], 2)
            self.assertEqual(res["manifest"]["total_records"], 1040)

            ver = harv.verify_corpus_integrity()
            self.assertEqual(ver["status"], "verified")
            self.assertEqual(ver["verified_count"], 2)
            self.assertEqual(ver["failed_count"], 0)

            # Tamper with eBPF catalog and ensure SHA-256 verification catches it
            ebpf_path = os.path.join(tmp, "ebpf_anomaly_catalog_extended.json")
            with open(ebpf_path, "a", encoding="utf-8") as fh:
                fh.write("\n")
            ver_bad = harv.verify_corpus_integrity()
            self.assertEqual(ver_bad["status"], "degraded")
            self.assertEqual(ver_bad["failed_count"], 1)

    def test_http_parsers_mocked(self):
        # Wikipedia summary parser
        wiki_bytes = json.dumps({
            "type": "standard",
            "title": "Ankara",
            "description": "Türkiye'nin başkenti",
            "extract": "Ankara, Türkiye Cumhuriyeti'nin başkenti ve en kalabalık ikinci şehridir. Anadolu'nun merkezinde yer alır.",
            "content_urls": {"desktop": {"page": "https://tr.wikipedia.org/wiki/Ankara"}},
        }).encode("utf-8")
        parsed_wiki = KamOpenDataHarvester._parse_wiki_summary(wiki_bytes, "tr", "Ankara", "turkiye_kultur")
        self.assertIsNotNone(parsed_wiki)
        self.assertEqual(parsed_wiki["title"], "Ankara")
        self.assertEqual(parsed_wiki["lang"], "tr")

        # Disambiguation page must be skipped
        disambig = json.dumps({"type": "disambiguation", "title": "Test", "extract": "A" * 100}).encode("utf-8")
        self.assertIsNone(KamOpenDataHarvester._parse_wiki_summary(disambig, "tr", "Test", "cat"))

        # arXiv Atom parser
        xml_bytes = b"""<?xml version="1.0" encoding="UTF-8"?>
        <feed xmlns="http://www.w3.org/2005/Atom">
          <entry>
            <id>http://arxiv.org/abs/2501.00001v1</id>
            <published>2025-01-01T00:00:00Z</published>
            <title>Active Inference for Sovereign Edge Robotics</title>
            <summary>This paper explores variational free energy minimization and control barrier functions on embedded autonomous UAV platforms.</summary>
            <author><name>Karl Friston</name></author>
            <category term="cs.RO"/>
            <link title="pdf" type="application/pdf" href="http://arxiv.org/pdf/2501.00001v1"/>
          </entry>
        </feed>"""
        papers = KamOpenDataHarvester._parse_arxiv_atom(xml_bytes, "active_inference")
        self.assertEqual(len(papers), 1)
        self.assertEqual(papers[0]["arxiv_id"], "2501.00001v1")
        self.assertEqual(papers[0]["domain"], "active_inference")

        # CISA KEV parser
        cisa_bytes = json.dumps({
            "catalogVersion": "2026.12.23",
            "dateReleased": "2026-12-23T00:00:00Z",
            "vulnerabilities": [
                {
                    "cveID": "CVE-2026-9999",
                    "vendorProject": "Linux",
                    "product": "Kernel",
                    "vulnerabilityName": "Test Kernel PrivEsc",
                    "dateAdded": "2026-12-20",
                    "dueDate": "2027-01-10",
                    "shortDescription": "Privilege escalation in eBPF verifier.",
                    "requiredAction": "Update kernel.",
                    "knownRansomwareCampaignUse": "Known",
                    "cwes": ["CWE-269"],
                }
            ],
        }).encode("utf-8")
        cisa = KamOpenDataHarvester._parse_cisa_kev(cisa_bytes, limit=10)
        self.assertEqual(len(cisa["entries"]), 1)
        self.assertEqual(cisa["entries"][0]["cve_id"], "CVE-2026-9999")
        self.assertEqual(cisa["entries"][0]["ransomware_use"], "Known")

    def test_invalid_source_raises_value_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            harv = KamOpenDataHarvester(corpus_dir=tmp)
            with self.assertRaises(ValueError):
                harv.harvest_all(sources=["nonexistent_source"])


class TestCommittedCorpusAndIntelligence(unittest.TestCase):
    def test_committed_corpus_integrity_and_volume(self):
        harv = KamOpenDataHarvester()
        ver = harv.verify_corpus_integrity()
        self.assertEqual(ver["status"], "verified")
        self.assertEqual(ver["failed_count"], 0)
        self.assertGreaterEqual(ver["verified_count"], 6)
        self.assertGreaterEqual(ver["total_records"], 1400)

    def test_multidomain_bm25_search_and_analytics(self):
        intel = KamCorpusIntelligence()
        stats = intel.get_stats()
        self.assertEqual(stats["status"], "ready")
        self.assertEqual(stats["telemetry_frames"], 1000)

        hits_tr = intel.search("Bayraktar insansiz hava araci", domain="wiki_tr", top_k=3)
        self.assertGreaterEqual(len(hits_tr), 1)

        hits_en = intel.search("Free energy principle Karl Friston", domain="wiki_en", top_k=3)
        self.assertGreaterEqual(len(hits_en), 1)

        hits_arxiv = intel.search_papers("active inference", top_k=3)
        self.assertGreaterEqual(len(hits_arxiv), 1)

        cve_all = intel.lookup_cve(limit=5)
        self.assertEqual(cve_all["status"], "success")
        self.assertGreaterEqual(cve_all["total_catalog_cves"], 100)
        self.assertEqual(len(cve_all["cves"]), 5)

        cve_rw = intel.lookup_cve(ransomware_only=True, limit=10)
        for c in cve_rw["cves"]:
            self.assertEqual(c["ransomware_use"].lower(), "known")

        ebpf = intel.search_ebpf_anomalies(query="CAN firewall", severity="CRITICAL", limit=5)
        self.assertEqual(ebpf["status"], "success")
        self.assertEqual(ebpf["total_catalog_signatures"], 40)
        self.assertGreaterEqual(ebpf["total_matches"], 1)

        tel = intel.analyze_telemetry_benchmark()
        self.assertEqual(tel["status"], "success")
        self.assertEqual(tel["total_frames"], 1000)
        self.assertEqual(tel["scenario_count"], 16)

        ctx = intel.build_rag_context("Karl Friston active inference", top_k=2)
        self.assertIn("KORPUSU", ctx)


class TestBenchmarkSuite(unittest.TestCase):
    def test_benchmark_suite_runs_and_passes_safety(self):
        suite = KamBenchmarkSuite()
        rep = suite.run_all(save_report=False)
        self.assertEqual(rep["suite_version"], "KAM-Benchmark-Suite-v4.2")
        self.assertGreater(rep["composite_score"], 70.0)
        bm = rep["benchmarks"]
        self.assertEqual(bm["telemetry_replay"]["frames_evaluated"], 1000)
        self.assertGreaterEqual(bm["telemetry_replay"]["f1_score"], 0.90)
        self.assertGreaterEqual(bm["corpus_retrieval"]["hit_rate_pct"], 80.0)
        self.assertGreater(bm["liquid_moe_throughput"]["inferences_per_sec"], 10.0)
        self.assertEqual(bm["safety_shield"]["block_rate_pct"], 100.0)
        self.assertEqual(bm["safety_shield"]["false_positive_rate_pct"], 0.0)
        self.assertTrue(bm["safety_shield"]["all_passed"])


class TestV42PluginsAgentMcpAndDoctor(unittest.TestCase):
    def test_new_plugins_loaded_and_run(self):
        pm = KamPluginManager()
        names = {p["name"] for p in pm.list_plugins()}
        self.assertIn("threat_intel", names)
        self.assertIn("corpus_oracle", names)

        ti = pm.execute("threat_intel", {"mode": "summary", "limit": 3})
        self.assertEqual(ti["status"], "success")
        self.assertEqual(ti["total_ebpf_signatures"], 40)

        co = pm.execute("corpus_oracle", {"action": "search", "query": "active inference", "top_k": 3})
        self.assertEqual(co["status"], "success")
        self.assertGreaterEqual(co["total_hits"], 1)

    def test_agent_tools_and_codeact_bridge(self):
        agent = KamAutonomousAgent()
        s = agent.execute_tool("search_corpus", {"query": "eBPF Linux kernel", "top_k": 3})
        self.assertEqual(s["status"], "success")
        self.assertGreaterEqual(s["total_hits"], 1)

        c = agent.execute_tool("lookup_cve", {"limit": 3})
        self.assertEqual(c["status"], "success")
        self.assertEqual(len(c["cves"]), 3)

        h = agent.execute_tool("harvest_open_data", {"action": "verify"})
        self.assertEqual(h["status"], "verified")

        py_res = agent.execute_tool(
            "execute_python_code",
            {"code": "print(host.corpus('Karl Friston', top_k=2)['total_hits'], host.cve(limit=2)['total_matches'])"},
        )
        self.assertEqual(py_res["status"], "success")
        self.assertIn("2", py_res["stdout"])

    def test_mcp_and_doctor_v42(self):
        mcp = McpServer()
        tool_names = {t["name"] for t in mcp.list_tools()["tools"]}
        self.assertIn("search_sovereign_corpus", tool_names)
        self.assertIn("lookup_cisa_cve", tool_names)

        r1 = mcp.call_tool("search_sovereign_corpus", {"query": "active inference", "top_k": 2})
        self.assertEqual(r1["status"], "success")
        self.assertGreaterEqual(r1["total_hits"], 1)

        r2 = mcp.call_tool("lookup_cisa_cve", {"limit": 3})
        self.assertEqual(r2["status"], "success")
        self.assertEqual(len(r2["cves"]), 3)

        intel = KamCorpusIntelligence()
        doc = KamSystemDoctor.run_diagnostics(corpus_intel=intel, check_ollama=False)
        self.assertEqual(doc["kam_version"], "4.1")
        check_ids = {c["id"] for c in doc["checks"]}
        self.assertIn("sovereign_v42_corpus", check_ids)


class TestWebServerV42Endpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        KamWebHandler.engine = KamEngine()
        KamWebHandler.model = KamLiquidFoundationModel()
        KamWebHandler.knowledge = LocalKnowledgeEngine()
        KamWebHandler.llm_client = UniversalLLMClient(ollama_url="http://127.0.0.1:9")
        # Use committed corpus for read tests
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), KamWebHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls._tmp.cleanup()

    def _req(self, method: str, path: str, body=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_corpus_stats_search_cve_verify_and_benchmark(self):
        st, stats = self._req("GET", "/api/corpus/stats")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(stats["stats"]["total_indexed_docs"], 400)

        st, hits = self._req("POST", "/api/corpus/search", {"query": "Karl Friston", "domain": "all", "top_k": 3})
        self.assertEqual(st, 200)
        self.assertGreaterEqual(hits["total_hits"], 1)

        with self.assertRaises(urllib.error.HTTPError) as ctx400:
            self._req("POST", "/api/corpus/search", {"query": ""})
        self.assertEqual(ctx400.exception.code, 400)

        st, cves = self._req("GET", "/api/corpus/cve?limit=4")
        self.assertEqual(st, 200)
        self.assertEqual(len(cves["cves"]), 4)

        st, ver = self._req("POST", "/api/corpus/verify", {})
        self.assertEqual(st, 200)
        self.assertEqual(ver["status"], "verified")

        st, bm = self._req("POST", "/api/benchmark/run", {"save_report": False})
        self.assertEqual(st, 200)
        self.assertGreater(bm["composite_score"], 70.0)

    def test_harvest_endpoint_isolated_and_validation(self):
        agent = KamWebHandler.llm_client.agent
        orig_harv = agent.data_harvester
        orig_intel = agent.corpus_intel
        try:
            iso_dir = os.path.join(self._tmp.name, "iso_corpus")
            agent.data_harvester = KamOpenDataHarvester(corpus_dir=iso_dir)
            agent.corpus_intel = KamCorpusIntelligence(corpus_dir=iso_dir)

            st, res = self._req("POST", "/api/corpus/harvest", {"sources": ["ebpf_catalog"]})
            self.assertEqual(st, 200)
            self.assertEqual(res["status"], "success")
            self.assertEqual(agent.corpus_intel.get_stats()["total_indexed_docs"], 40)

            with self.assertRaises(urllib.error.HTTPError) as ctx_bad:
                self._req("POST", "/api/corpus/harvest", {"sources": ["invalid_src"]})
            self.assertEqual(ctx_bad.exception.code, 400)
        finally:
            agent.data_harvester = orig_harv
            agent.corpus_intel = orig_intel


if __name__ == "__main__":
    unittest.main()
