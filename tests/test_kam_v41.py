import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))

from kam.rag_indexer import KamWorkspaceRAG
from kam.checkpoint_vault import KamCheckpointVault
from kam.mission_planner import KamMissionPlanner
from kam.plugin_manager import KamPluginManager
from kam.autonomous_agent import KamAutonomousAgent
from kam.audit_engine import KamSystemDoctor
from kam.web_server import (
    KamWebHandler,
    ThreadingHTTPServer,
    KamEngine,
    KamLiquidFoundationModel,
    LocalKnowledgeEngine,
)
from kam.real_llm import UniversalLLMClient


class TestWorkspaceRAG(unittest.TestCase):
    def test_incremental_indexing_and_hybrid_search(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = os.path.join(tmp, "ws")
            os.makedirs(ws, exist_ok=True)
            f1 = os.path.join(ws, "alpha.py")
            f2 = os.path.join(ws, "notlar.md")
            with open(f1, "w", encoding="utf-8") as fh:
                fh.write("def compute_lyapunov_barrier(x):\n    return x * x + 1.0\n")
            with open(f2, "w", encoding="utf-8") as fh:
                fh.write("# KAM Egemen Belge\nKarl Friston Serbest Enerji ve Dirlik dengesi.\n")

            idx_path = os.path.join(tmp, "rag_index.json")
            rag = KamWorkspaceRAG(storage_path=idx_path, workspace_root=ws)

            res1 = rag.index_directory()
            self.assertEqual(res1["status"], "success")
            self.assertEqual(res1["indexed_files"], 2)
            self.assertGreaterEqual(res1["total_chunks"], 2)

            # Second run should be incremental (0 newly indexed, 2 unchanged)
            res2 = rag.index_directory()
            self.assertEqual(res2["indexed_files"], 0)
            self.assertEqual(res2["unchanged_files"], 2)

            # Query in English technical symbol
            hits_py = rag.query("compute_lyapunov_barrier", top_k=3, ext_filter=".py")
            self.assertTrue(len(hits_py) >= 1)
            self.assertEqual(hits_py[0]["path"], "alpha.py")

            # Query with Turkish diacritics normalized
            hits_tr = rag.query("Dirlik dengesi Friston", top_k=3)
            self.assertTrue(len(hits_tr) >= 1)
            self.assertEqual(hits_tr[0]["path"], "notlar.md")

            # Reload from disk persistence
            rag_reloaded = KamWorkspaceRAG(storage_path=idx_path, workspace_root=ws)
            self.assertEqual(rag_reloaded.get_stats()["total_files"], 2)
            ctx = rag_reloaded.build_context_block("lyapunov barrier")
            self.assertIn("alpha.py", ctx)

            # Clear index
            clr = rag_reloaded.clear()
            self.assertEqual(clr["status"], "cleared")
            self.assertEqual(rag_reloaded.get_stats()["total_chunks"], 0)


class TestCheckpointVault(unittest.TestCase):
    def test_snapshot_diff_restore_and_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "sample.txt")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write("satir 1\nsatir 2\n")

            vault = KamCheckpointVault(
                storage_path=os.path.join(tmp, "checkpoints.json"),
                blobs_dir=os.path.join(tmp, "blobs"),
            )
            created = vault.create_checkpoint(target, reason="test_before_edit")
            self.assertEqual(created["status"], "created")
            cid = created["checkpoint"]["id"]

            # Mutate file
            with open(target, "w", encoding="utf-8") as fh:
                fh.write("satir 1\ndegisti satir 2\nsatir 3\n")

            diff_res = vault.diff_checkpoint(cid)
            self.assertEqual(diff_res["status"], "success")
            self.assertTrue(diff_res["changed"])
            self.assertIn("-satir 2", diff_res["diff"])
            self.assertIn("+degisti satir 2", diff_res["diff"])

            # Restore atomically
            restored = vault.restore_checkpoint(cid)
            self.assertEqual(restored["status"], "restored")
            with open(target, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "satir 1\nsatir 2\n")

            # Delete checkpoint and verify orphan blob cleanup
            self.assertTrue(vault.delete_checkpoint(cid))
            self.assertFalse(vault.delete_checkpoint(cid))
            self.assertEqual(vault.get_stats()["total_checkpoints"], 0)


class TestMissionPlannerAndPlugins(unittest.TestCase):
    def test_mission_plan_dry_run_and_execute(self):
        with tempfile.TemporaryDirectory() as tmp:
            called = []

            def fake_exec(tool_name, args):
                called.append(tool_name)
                return {"status": "success", "tool": tool_name, "echo": args}

            planner = KamMissionPlanner(
                storage_path=os.path.join(tmp, "missions.json"),
                tool_executor=fake_exec,
            )
            plan_res = planner.plan_mission("Sistemi, kodu ve ağı güvenlik açısından denetle")
            self.assertEqual(plan_res["status"], "planned")
            mission = plan_res["mission"]
            self.assertGreaterEqual(mission["total_steps"], 4)
            self.assertGreater(mission["expected_total_fe_reduction"], 0.5)

            dry_res = planner.execute_mission(mission_id=mission["id"], dry_run=True)
            self.assertEqual(dry_res["status"], "dry_run")
            self.assertEqual(len(called), 0)

            live_res = planner.execute_mission(mission_id=mission["id"], dry_run=False)
            self.assertEqual(live_res["status"], "completed")
            self.assertEqual(len(called), mission["total_steps"])

            # Reload persistence
            planner2 = KamMissionPlanner(storage_path=os.path.join(tmp, "missions.json"))
            self.assertEqual(len(planner2.list_missions()), 1)

    def test_production_plugins_loaded_and_executable(self):
        pm = KamPluginManager()
        names = {p["name"] for p in pm.list_plugins()}
        self.assertIn("system_pulse", names)
        self.assertIn("git_sentinel", names)
        self.assertIn("env_guard", names)

        git_res = pm.execute("git_sentinel", {"max_commits": 3})
        self.assertEqual(git_res["status"], "success")
        self.assertIn("branch", git_res)
        self.assertIsInstance(git_res["recent_commits"], list)

        env_res = pm.execute("env_guard", {})
        self.assertEqual(env_res["status"], "success")
        self.assertIn("python_version", env_res)
        self.assertIn("disk", env_res)

    def test_agent_auto_checkpoint_on_edit_and_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            agent = KamAutonomousAgent(workspace_root=tmp)
            target = os.path.join(tmp, "demo.py")
            r1 = agent.execute_tool("write_file", {"path": target, "content": "x = 1\n"})
            self.assertEqual(r1["status"], "success")
            self.assertNotIn("checkpoint_id", r1)  # new file

            r2 = agent.execute_tool("edit_file", {"path": target, "target": "x = 1", "replacement": "x = 42"})
            self.assertEqual(r2["status"], "success")
            self.assertIn("checkpoint_id", r2)
            cid = r2["checkpoint_id"]

            rest = agent.execute_tool("manage_checkpoints", {"action": "restore", "checkpoint_id": cid})
            self.assertEqual(rest["status"], "restored")
            with open(target, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "x = 1\n")

    def test_doctor_reports_v41_engines(self):
        with tempfile.TemporaryDirectory() as tmp:
            agent = KamAutonomousAgent(workspace_root=tmp)
            report = KamSystemDoctor.run_diagnostics(
                workspace_root=tmp,
                rag_indexer=agent.rag_indexer,
                checkpoint_vault=agent.checkpoint_vault,
                plugin_manager=agent.plugin_manager,
                mission_planner=agent.mission_planner,
                check_ollama=False,
            )
            self.assertEqual(report["kam_version"], "4.1")
            check_ids = {c["id"] for c in report["checks"]}
            self.assertIn("sovereign_v41_engines", check_ids)


class TestWebServerV41Endpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.ws = os.path.join(cls._tmp.name, "ws")
        os.makedirs(cls.ws, exist_ok=True)
        cls.sample_file = os.path.join(cls.ws, "kernel_note.py")
        with open(cls.sample_file, "w", encoding="utf-8") as fh:
            fh.write("def sovereign_jit_patch():\n    return 'KAM_V41_OK'\n")

        KamWebHandler.engine = KamEngine()
        KamWebHandler.model = KamLiquidFoundationModel()
        KamWebHandler.knowledge = LocalKnowledgeEngine()
        KamWebHandler.llm_client = UniversalLLMClient(ollama_url="http://127.0.0.1:9")
        # Isolate RAG, Vault, and Mission Planner inside temp dir
        agent = KamWebHandler.llm_client.agent
        agent.rag_indexer = KamWorkspaceRAG(
            storage_path=os.path.join(cls._tmp.name, "rag.json"),
            workspace_root=cls.ws,
        )
        agent.checkpoint_vault = KamCheckpointVault(
            storage_path=os.path.join(cls._tmp.name, "chk.json"),
            blobs_dir=os.path.join(cls._tmp.name, "blobs"),
        )
        agent.mission_planner = KamMissionPlanner(
            storage_path=os.path.join(cls._tmp.name, "missions.json"),
            tool_executor=agent.execute_tool,
        )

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
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_rag_api_lifecycle(self):
        st, idx = self._req("POST", "/api/rag/index", {"force": True})
        self.assertEqual(st, 200)
        self.assertEqual(idx["indexed_files"], 1)

        st, status = self._req("GET", "/api/rag/status")
        self.assertEqual(st, 200)
        self.assertEqual(status["total_files"], 1)

        st, search = self._req("POST", "/api/rag/search", {"query": "sovereign_jit_patch"})
        self.assertEqual(st, 200)
        self.assertGreaterEqual(search["total_hits"], 1)
        self.assertEqual(search["hits"][0]["path"], "kernel_note.py")

        st, clr = self._req("DELETE", "/api/rag/index")
        self.assertEqual(st, 200)
        self.assertEqual(clr["status"], "cleared")

    def test_checkpoints_api_lifecycle(self):
        st, created = self._req("POST", "/api/checkpoints", {"path": self.sample_file, "reason": "api_test"})
        self.assertEqual(st, 201)
        cid = created["checkpoint"]["id"]

        # Modify file on disk
        with open(self.sample_file, "w", encoding="utf-8") as fh:
            fh.write("def sovereign_jit_patch():\n    return 'MODIFIED'\n")

        st, diff = self._req("GET", f"/api/checkpoints/{cid}/diff")
        self.assertEqual(st, 200)
        self.assertTrue(diff["changed"])

        st, restored = self._req("POST", f"/api/checkpoints/{cid}/restore", {})
        self.assertEqual(st, 200)
        self.assertEqual(restored["status"], "restored")

        with open(self.sample_file, "r", encoding="utf-8") as fh:
            self.assertIn("KAM_V41_OK", fh.read())

        st, deleted = self._req("DELETE", f"/api/checkpoints/{cid}")
        self.assertEqual(st, 200)
        self.assertEqual(deleted["deleted_id"], cid)

    def test_missions_and_plugin_run_api(self):
        st, planned = self._req("POST", "/api/missions/plan", {"goal": "Sistem sağlığını ve git durumunu denetle"})
        self.assertEqual(st, 201)
        mid = planned["mission"]["id"]

        st, executed = self._req("POST", "/api/missions/execute", {"mission_id": mid, "dry_run": True})
        self.assertEqual(st, 200)
        self.assertEqual(executed["status"], "dry_run")

        st, listed = self._req("GET", "/api/missions")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(listed["total"], 1)

        st, plug = self._req("POST", "/api/plugins/run", {"name": "env_guard", "arguments": {}})
        self.assertEqual(st, 200)
        self.assertEqual(plug["status"], "success")
        self.assertIn("python_version", plug)


if __name__ == "__main__":
    unittest.main()
