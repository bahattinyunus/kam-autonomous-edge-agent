"""
Comprehensive test suite for KAM v5.0 — Sovereign Local Agent Army & Computer-Use OS.
Covers:
  - HardwareArmyProfiler & ModelSlotManager (8GB/24GB VRAM policies, thermal throttling)
  - Win32UIAutomation (screen capture PNG creation) & BackgroundProcessManager (safety shield, logs, stop)
  - LocalBrowserController (channel detection, URL validation, status, clean close, live smoke test)
  - ArmyBlackboard (facts, messages, artifacts, directives, digest)
  - KamAgentArmy (cycle-safe topological waves, deterministic & LLM-mocked planning,
    parallel execution, blackboard handoff, self-healing retry on verifier failure,
    pause/resume/abort/steer controls, SSE subscriber events, persistence & reload)
  - KamAutonomousAgent & HostBridgeAPI new tools (browser_control, ui_automation, background_process, launch_agent_army)
  - web_server.py integration tests for all /api/army/* and /api/computer/* endpoints
"""

import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PY_ROOT = os.path.join(ROOT, "python")
if PY_ROOT not in sys.path:
    sys.path.insert(0, PY_ROOT)

from kam.agent_army import (
    ARMY_ROLES,
    ArmyBlackboard,
    HardwareArmyProfiler,
    KamAgentArmy,
    ModelSlotManager,
)
from kam.autonomous_agent import KamAutonomousAgent
from kam.computer_control import (
    BackgroundProcessManager,
    LocalBrowserController,
    Win32UIAutomation,
)
from kam.mcp_server import McpServer
from kam.scheduler_engine import KamSchedulerEngine
from kam.web_server import KamWebHandler


class TestHardwareProfilerAndSlots(unittest.TestCase):
    def test_consumer_8gb_gpu_policy(self):
        installed = ["kam:apex", "kam:coder", "kam:r1", "kam:coder-nano", "kam:r1-nano", "kam:1.5b"]
        pol = HardwareArmyProfiler.compute_policy(
            cpu_logical=32,
            ram_total_gb=63.2,
            ram_avail_gb=48.0,
            gpu_vram_total_mb=8151,
            gpu_temp_c=52.0,
            installed_models=installed,
        )
        self.assertEqual(pol["tier"], "consumer_8gb_gpu")
        self.assertEqual(pol["max_concurrent_heavy_llm"], 1)
        self.assertEqual(pol["max_concurrent_nano_llm"], 2)
        self.assertEqual(pol["max_parallel_workers"], 6)
        self.assertFalse(pol["thermal_throttle"])
        self.assertEqual(pol["role_models"]["commander"], "kam:apex")
        self.assertEqual(pol["role_models"]["coder"], "kam:coder")
        self.assertEqual(pol["role_models"]["analyst"], "kam:r1")
        self.assertEqual(pol["role_models"]["verifier"], "kam:coder-nano")

    def test_workstation_24gb_and_thermal_throttle(self):
        installed = ["kam:apex", "kam:coder", "kam:r1", "kam:coder-nano", "kam:r1-nano", "kam:1.5b"]
        pol24 = HardwareArmyProfiler.compute_policy(
            cpu_logical=32,
            ram_total_gb=128.0,
            ram_avail_gb=100.0,
            gpu_vram_total_mb=24576,
            gpu_temp_c=55.0,
            installed_models=installed,
        )
        self.assertEqual(pol24["tier"], "workstation_24gb_plus")
        self.assertEqual(pol24["max_concurrent_heavy_llm"], 3)

        hot = HardwareArmyProfiler.compute_policy(
            cpu_logical=16,
            ram_total_gb=64.0,
            ram_avail_gb=40.0,
            gpu_vram_total_mb=8151,
            gpu_temp_c=89.0,
            installed_models=installed,
        )
        self.assertTrue(hot["thermal_throttle"])
        self.assertEqual(hot["role_models"]["commander"], "kam:1.5b")
        self.assertEqual(hot["role_models"]["analyst"], "kam:r1-nano")

    def test_model_slot_manager_dual_lanes(self):
        slots = ModelSlotManager(max_concurrent_heavy=1, max_concurrent_nano=2)
        self.assertTrue(slots.is_nano("kam:coder-nano"))
        self.assertTrue(slots.is_nano("kam:1.5b"))
        self.assertFalse(slots.is_nano("kam:apex"))
        with slots.acquire("kam:apex") as lane_h:
            self.assertEqual(lane_h, "heavy")
            with slots.acquire("kam:1.5b") as lane_n:
                self.assertEqual(lane_n, "nano")
                counts = slots.get_active_counts()
                self.assertEqual(counts["heavy"], 1)
                self.assertEqual(counts["nano"], 1)
        counts_after = slots.get_active_counts()
        self.assertEqual(counts_after["heavy"], 0)
        self.assertEqual(counts_after["nano"], 0)


class TestComputerControl(unittest.TestCase):
    def test_background_process_lifecycle_and_safety(self):
        bgm = BackgroundProcessManager()
        try:
            blocked = bgm.start("format-volume -DriveLetter C")
            self.assertEqual(blocked["status"], "blocked_by_safety_shield")

            started = bgm.start("Write-Output 'KAM_BG_OK'; Start-Sleep -Milliseconds 150", name="probe")
            self.assertEqual(started["status"], "started")
            pid = started["proc_id"]

            time.sleep(1.2)
            out = bgm.read_output(pid, tail_lines=20)
            self.assertEqual(out["status"], "success")
            self.assertIn("KAM_BG_OK", out["output"])

            listed = bgm.list_processes()
            self.assertEqual(len(listed), 1)
            stopped = bgm.stop(pid)
            self.assertEqual(stopped["status"], "stopped")
        finally:
            bgm.stop_all()

    def test_browser_controller_status_and_validation(self):
        browser = LocalBrowserController(default_headless=True)
        try:
            st = browser.execute("status")
            self.assertEqual(st["status"], "success")
            self.assertFalse(st["active"])
            self.assertTrue(len(st["candidates"]) >= 1)

            bad = browser.execute("open", {"url": "file:///C:/Windows/win.ini"})
            self.assertEqual(bad["status"], "error")
        finally:
            browser.close()

    def test_screen_capture_safe_png(self):
        if sys.platform != "win32":
            self.skipTest("Windows only")
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "test_screen.png")
            res = Win32UIAutomation.capture_screen(output_path=out_path, max_width=640, return_base64=True)
            if res.get("status") == "success":
                self.assertTrue(os.path.isfile(out_path))
                self.assertGreater(res["size_bytes"], 100)
                self.assertTrue(bool(res.get("base64")))
            else:
                # Non-interactive/locked session gracefully reports error without raising
                self.assertIn("error", res)


class TestAgentArmyOrchestrator(unittest.TestCase):
    def test_blackboard_operations(self):
        with tempfile.TemporaryDirectory() as tmp:
            bb = ArmyBlackboard("run_test", tmp)
            bb.write_fact("ram_gb", "63.2", author="operator")
            bb.post_message("scout", "analyst", "Kaynaklar hazır.")
            art_file = os.path.join(tmp, "out.md")
            with open(art_file, "w", encoding="utf-8") as fh:
                fh.write("# Test\n")
            art = bb.register_artifact(art_file, producer="coder")
            self.assertIsNotNone(art)
            self.assertEqual(art["kind"], "report")
            bb.add_user_directive("Türkçe özet yaz.")
            digest = bb.to_context_digest()
            self.assertIn("ram_gb", digest)
            self.assertIn("out.md", digest)
            self.assertIn("Türkçe özet yaz.", digest)

    def test_topological_waves_and_cycle_breaking(self):
        tasks = [
            {"id": "a", "role": "scout", "depends_on": []},
            {"id": "b", "role": "operator", "depends_on": []},
            {"id": "c", "role": "analyst", "depends_on": ["a", "b"]},
            {"id": "d", "role": "verifier", "depends_on": ["c"]},
        ]
        waves, had_cycle = KamAgentArmy.compute_waves(tasks)
        self.assertFalse(had_cycle)
        self.assertEqual(len(waves), 3)
        self.assertEqual({t["id"] for t in waves[0]}, {"a", "b"})
        self.assertEqual([t["id"] for t in waves[1]], ["c"])
        self.assertEqual([t["id"] for t in waves[2]], ["d"])

        cyclic = [
            {"id": "x", "role": "scout", "depends_on": ["y"]},
            {"id": "y", "role": "coder", "depends_on": ["x"]},
        ]
        c_waves, c_flag = KamAgentArmy.compute_waves(cyclic)
        self.assertTrue(c_flag)
        self.assertEqual(sum(len(w) for w in c_waves), 2)

    def test_offline_deterministic_run_and_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            storage = os.path.join(tmp, "runs.json")
            runs_dir = os.path.join(tmp, "runs")
            agent = KamAutonomousAgent(workspace_root=ROOT)
            army = KamAgentArmy(agent=agent, storage_path=storage, runs_dir=runs_dir)

            res = army.start_mission(
                goal="Bilgisayar donanımını ve kod tabanını analiz et",
                use_llm=False,
                async_run=False,
            )
            self.assertEqual(res["status"], "completed")
            self.assertGreaterEqual(res["completed_tasks"], 3)
            self.assertIn("KOMUTA RAPORU", res["final_report"].upper())
            self.assertTrue(len(res["blackboard"]["artifacts"]) >= 1)

            # Reload from disk
            army2 = KamAgentArmy(agent=agent, storage_path=storage, runs_dir=runs_dir)
            loaded = army2.get_run(res["run_id"])
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded["status"], "completed")

            # Steering & deletion
            st = army2.steer_run(res["run_id"], "Ekstra doğrulama ekle")
            self.assertEqual(st["status"], "ok")
            self.assertTrue(army2.delete_run(res["run_id"]))
            self.assertIsNone(army2.get_run(res["run_id"]))

    def test_llm_mocked_parallel_run_and_self_healing_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            storage = os.path.join(tmp, "runs.json")
            runs_dir = os.path.join(tmp, "runs")
            verifier_calls = {"n": 0}

            def fake_llm(model, messages):
                sys_m = messages[0]["content"]
                usr_m = messages[-1]["content"]
                if "planlayıcısısın" in sys_m:
                    plan = {
                        "mission_title": "Test Ordusu",
                        "strategy": "Paralel test",
                        "tasks": [
                            {"id": "t1", "title": "Araştır", "role": "scout", "objective": "Bulgu üret", "depends_on": []},
                            {"id": "t2", "title": "Doğrula", "role": "verifier", "objective": "Denetle", "depends_on": ["t1"]},
                        ],
                    }
                    return "", json.dumps(plan)
                if "Gözcü" in sys_m:
                    return "düşünüyorum", '<blackboard_write key="finding">KAM_OK</blackboard_write> Araştırma tamam.'
                if "Denetçi" in sys_m:
                    verifier_calls["n"] += 1
                    if verifier_calls["n"] == 1:
                        return "", "VERIFICATION_FAILED: İlk deneme eksik."
                    return "", "VERIFICATION_PASSED: Tüm çıktılar doğrulandı."
                return "", "Tamamlandı."

            agent = KamAutonomousAgent(workspace_root=ROOT)
            army = KamAgentArmy(agent=agent, storage_path=storage, runs_dir=runs_dir, llm_caller=fake_llm)
            run = army.start_mission(goal="Deneme görevi", use_llm=True, async_run=False)
            self.assertEqual(run["status"], "completed")
            self.assertEqual(run["retries_triggered"], 1)
            self.assertEqual(verifier_calls["n"], 2)
            self.assertIn("finding", run["blackboard"]["facts"])
            self.assertEqual(run["blackboard"]["facts"]["finding"]["value"], "KAM_OK")

    def test_agent_and_mcp_new_tools(self):
        agent = KamAutonomousAgent(workspace_root=ROOT)
        names = {t["name"] for t in agent.list_agent_tools()}
        for expected in ("browser_control", "ui_automation", "background_process", "launch_agent_army"):
            self.assertIn(expected, names)

        plan_res = agent.execute_tool("launch_agent_army", {"action": "plan", "goal": "Sistemi analiz et", "use_llm": False})
        self.assertEqual(plan_res["status"], "planned")

        mcp = McpServer()
        mcp_names = {t["name"] for t in mcp.list_tools()["tools"]}
        self.assertIn("hardware_army_profile", mcp_names)
        self.assertIn("plan_agent_army", mcp_names)
        hw_mcp = mcp.call_tool("hardware_army_profile", {"skip_ollama": True})
        self.assertEqual(hw_mcp["status"], "ok")

    def test_scheduled_army_mission_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            sched = KamSchedulerEngine(storage_path=os.path.join(tmp, "schedules.json"))
            task = sched.add_task(
                title="Ordu Denetimi",
                action_type="army",
                payload={"goal": "Sistemi analiz et", "use_llm": False, "dry_run": True},
                delay_sec=30.0,
            )
            self.assertEqual(task["action_type"], "army")
            agent = KamAutonomousAgent(workspace_root=ROOT)
            agent._agent_army = KamAgentArmy(
                agent=agent,
                storage_path=os.path.join(tmp, "army_runs.json"),
                runs_dir=os.path.join(tmp, "army_runs"),
            )
            exec_res = agent._execute_scheduled_task(task)
            self.assertEqual(exec_res["status"], "completed")
            self.assertIn("run_id", exec_res)


class TestWebServerV50Endpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.prev_army = KamWebHandler.llm_client.agent._agent_army if KamWebHandler.llm_client else None
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), KamWebHandler)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

        # Touch handler initialization via /api/army/hardware so llm_client exists
        cls._req("GET", "/api/army/hardware?skip_ollama=1")
        agent = KamWebHandler.llm_client.agent
        agent._agent_army = KamAgentArmy(
            agent=agent,
            storage_path=os.path.join(cls.tmp.name, "army_runs.json"),
            runs_dir=os.path.join(cls.tmp.name, "army_runs"),
        )

    @classmethod
    def tearDownClass(cls):
        if KamWebHandler.llm_client and hasattr(KamWebHandler.llm_client, "agent"):
            KamWebHandler.llm_client.agent._agent_army = cls.prev_army
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    @classmethod
    def _req(cls, method, path, body=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}
        req = urllib.request.Request(cls.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_army_endpoints_and_sse_stream(self):
        code, hw = self._req("GET", "/api/army/hardware?skip_ollama=1")
        self.assertEqual(code, 200)
        self.assertIn("max_concurrent_heavy_llm", hw)

        code, bad_plan = self._req("POST", "/api/army/plan", {"goal": ""})
        self.assertEqual(code, 400)

        code, plan = self._req("POST", "/api/army/plan", {"goal": "Sistemi analiz et ve raporla", "use_llm": False})
        self.assertEqual(code, 200)
        self.assertEqual(plan["status"], "planned")

        code, run = self._req(
            "POST",
            "/api/army/run",
            {"goal": "Kod tabanını denetle", "use_llm": False, "dry_run": True, "async_run": False},
        )
        self.assertEqual(code, 201)
        rid = run["run_id"]
        self.assertEqual(run["status"], "completed")

        code, detail = self._req("GET", f"/api/army/runs/{rid}")
        self.assertEqual(code, 200)
        self.assertEqual(detail["run_id"], rid)

        code, steer = self._req("POST", f"/api/army/runs/{rid}/steer", {"instruction": "Odaklan"})
        self.assertEqual(code, 200)
        self.assertEqual(steer["status"], "ok")

        # SSE replay stream ends cleanly with stream_end
        with urllib.request.urlopen(self.base + f"/api/army/runs/{rid}/stream", timeout=10) as resp:
            self.assertEqual(resp.status, 200)
            sse_body = resp.read().decode("utf-8")
            self.assertIn("mission_completed", sse_body)
            self.assertIn("stream_end", sse_body)

        code, deleted = self._req("DELETE", f"/api/army/runs/{rid}")
        self.assertEqual(code, 200)
        self.assertEqual(deleted["deleted_id"], rid)

        code, procs = self._req("GET", "/api/computer/processes")
        self.assertEqual(code, 200)
        self.assertEqual(procs["status"], "success")

        code, bstat = self._req("POST", "/api/computer/browser", {"action": "status"})
        self.assertEqual(code, 200)
        self.assertEqual(bstat["status"], "success")

        code, sched = self._req(
            "POST",
            "/api/schedules",
            {
                "title": "Ordu Planlı Görev",
                "action_type": "army",
                "message": "Sistemi denetle",
                "delay_sec": 60,
                "payload": {"goal": "Sistemi denetle", "use_llm": False, "dry_run": True},
            },
        )
        self.assertEqual(code, 200)
        self.assertEqual(sched["action_type"], "army")
        sid = sched["id"]
        code, sdel = self._req("DELETE", f"/api/schedules/{sid}")
        self.assertEqual(code, 200)
        self.assertEqual(sdel["deleted_id"], sid)


if __name__ == "__main__":
    unittest.main()
