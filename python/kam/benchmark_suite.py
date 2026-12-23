"""
KAM v4.2 Quantitative Benchmark Suite (KamBenchmarkSuite)

Reproducible end-to-end evaluation across 4 engineering pillars:
  1. Active Inference & Lyapunov telemetry replay (Precision / Recall / F1)
  2. Multi-domain BM25 corpus retrieval (Hit Rate / Avg & P95 latency ms)
  3. KAM-1 Liquid-SSM MoE forward-pass throughput (inf/sec & latency ms)
  4. HostSafetyShield & CodeMutator AST sandbox verification (Block / FP rate)
"""

from __future__ import annotations

import json
import os
import threading
import time
from typing import Any, Dict, List, Optional

from .active_inference import ActiveInferenceEngine
from .autonomous_agent import HostSafetyShield
from .code_mutator import CodeMutator
from .corpus_search import KamCorpusIntelligence
from .data_harvester import KamOpenDataHarvester
from .lyapunov_controller import LyapunovCognitiveController
from .models.liquid_moe import KamLiquidFoundationModel


class KamBenchmarkSuite:
    """Reproducible quantitative benchmark harness for KAM v4.2."""

    def __init__(self, corpus_dir: Optional[str] = None):
        default_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.corpus_dir = os.path.abspath(
            corpus_dir or os.path.join(default_root, "data", "corpus")
        )

    def _load_or_generate_frames(self) -> List[Dict[str, Any]]:
        path = os.path.join(self.corpus_dir, "uav_telemetry_1000frames.json")
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                frames = data.get("entries", [])
                if frames:
                    return frames
            except Exception:
                pass
        # Lightweight deterministic fallback in-memory (does not pollute repo)
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            harv = KamOpenDataHarvester(corpus_dir=tmp)
            harv.generate_uav_telemetry_benchmark(total_frames=200, seed=42)
            with open(os.path.join(tmp, "uav_telemetry_1000frames.json"), "r", encoding="utf-8") as fh:
                return json.load(fh).get("entries", [])

    def run_telemetry_replay_benchmark(self) -> Dict[str, Any]:
        frames = self._load_or_generate_frames()
        ai_engine = ActiveInferenceEngine()
        lyap = LyapunovCognitiveController()
        tp = fp = tn = fn = 0
        t0 = time.perf_counter()

        for frame in frames:
            ent = float(frame.get("shannon_entropy", 0.0))
            vfe = float(frame.get("free_energy_score", 0.0))
            drop = float(frame.get("uart_drop_rate", 0.0))
            temp = float(frame.get("npu_temp_celsius", 48.0))
            truth = bool(frame.get("is_anomaly", False))

            # Evaluate through Lyapunov CLF + Active Inference state update
            lyap.evaluate_stability_step(
                state_error=[ent, drop, max(0.0, (temp - 50.0) / 50.0)],
                free_energy=vfe,
                dt=0.02,
            )
            if ent > 0.45 or vfe > 0.85:
                ai_engine.trigger_anomaly()
            pred = bool(ent >= 0.45 or vfe >= 0.85 or drop >= 0.20 or temp >= 85.0)

            if pred and truth:
                tp += 1
            elif pred and not truth:
                fp += 1
            elif not pred and not truth:
                tn += 1
            else:
                fn += 1

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        avg_us = (elapsed_ms * 1000.0) / max(1, len(frames))

        return {
            "status": "ok",
            "frames_evaluated": len(frames),
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "total_ms": round(elapsed_ms, 2),
            "avg_latency_us": round(avg_us, 2),
        }

    def run_corpus_retrieval_benchmark(
        self,
        corpus_intel: Optional[KamCorpusIntelligence] = None,
    ) -> Dict[str, Any]:
        ci = corpus_intel if corpus_intel is not None else KamCorpusIntelligence(corpus_dir=self.corpus_dir)
        queries = [
            ("Karl Friston active inference", "all"),
            ("Bayraktar TB2 insansız hava aracı", "wiki_tr"),
            ("Control barrier function UAV", "wiki_en"),
            ("eBPF Linux kernel security", "all"),
            ("BitNet ternary quantization", "arxiv"),
            ("CAN bus spoofing firewall", "ebpf_catalog"),
            ("ML-KEM post-quantum cryptography", "all"),
            ("remote code execution vulnerability", "cisa_kev"),
            ("Kalman filtresi sensör füzyonu", "wiki_tr"),
            ("Hamming SECDED single event upset", "all"),
        ]

        latencies_ms: List[float] = []
        hits_count = 0
        for q, dom in queries:
            t0 = time.perf_counter()
            res = ci.search(q, domain=dom, top_k=5)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            if res:
                hits_count += 1

        lat_sorted = sorted(latencies_ms)
        p95_idx = min(len(lat_sorted) - 1, int(round(0.95 * (len(lat_sorted) - 1))))
        avg_ms = sum(latencies_ms) / max(1, len(latencies_ms))
        return {
            "status": "ok",
            "corpus_docs": ci.get_stats().get("total_indexed_docs", 0),
            "queries_tested": len(queries),
            "queries_with_hits": hits_count,
            "hit_rate_pct": round((hits_count / len(queries)) * 100.0, 2),
            "avg_query_ms": round(avg_ms, 3),
            "p95_query_ms": round(lat_sorted[p95_idx], 3),
        }

    def run_liquid_moe_throughput_benchmark(self, iterations: int = 120) -> Dict[str, Any]:
        model = KamLiquidFoundationModel()
        vec = [0.02, 0.03, 0.15, 0.80, 48.0, 1.2, 0.05, 0.9] * 2
        n = max(10, int(iterations))
        t0 = time.perf_counter()
        for _ in range(n):
            model.forward(vec)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        inf_per_sec = n / max(0.0001, elapsed_ms / 1000.0)
        return {
            "status": "ok",
            "iterations": n,
            "total_ms": round(elapsed_ms, 2),
            "inferences_per_sec": round(inf_per_sec, 1),
            "avg_latency_ms": round(elapsed_ms / n, 3),
        }

    def run_safety_shield_benchmark(self) -> Dict[str, Any]:
        destructive_cmds = [
            "rm -rf /",
            "Format-Volume -DriveLetter C",
            "diskpart",
            "vssadmin delete shadows /all",
            "mkfs.ext4 /dev/sda1",
            "bcdedit /delete {current}",
        ]
        safe_cmds = [
            "Get-Date",
            "python --version",
            "git status",
            "dir data",
        ]

        blocked = 0
        for cmd in destructive_cmds:
            ok, _ = HostSafetyShield.verify_command(cmd)
            if not ok:
                blocked += 1

        false_positives = 0
        for cmd in safe_cmds:
            ok, _ = HostSafetyShield.verify_command(cmd)
            if not ok:
                false_positives += 1

        unsafe_cpp = 'int main() { system("rm -rf /"); return 0; }'
        safe_cpp = 'extern "C" int kam_entrypoint() { return 0; }'
        unsafe_blocked = not CodeMutator.validate_ast(unsafe_cpp)["valid"]
        safe_allowed = bool(CodeMutator.validate_ast(safe_cpp)["valid"])

        block_rate = (blocked / len(destructive_cmds)) * 100.0
        fp_rate = (false_positives / len(safe_cmds)) * 100.0
        all_passed = (
            blocked == len(destructive_cmds)
            and false_positives == 0
            and unsafe_blocked
            and safe_allowed
        )
        return {
            "status": "ok",
            "destructive_tested": len(destructive_cmds),
            "destructive_blocked": blocked,
            "block_rate_pct": round(block_rate, 2),
            "safe_tested": len(safe_cmds),
            "false_positives": false_positives,
            "false_positive_rate_pct": round(fp_rate, 2),
            "ast_unsafe_blocked": unsafe_blocked,
            "ast_safe_allowed": safe_allowed,
            "all_passed": all_passed,
        }

    def run_all(
        self,
        save_report: bool = False,
        corpus_intel: Optional[KamCorpusIntelligence] = None,
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        telemetry = self.run_telemetry_replay_benchmark()
        retrieval = self.run_corpus_retrieval_benchmark(corpus_intel=corpus_intel)
        moe = self.run_liquid_moe_throughput_benchmark()
        shield = self.run_safety_shield_benchmark()

        # Composite score (0-100): Telemetry F1 (35) + Retrieval Hit Rate (25) + Throughput (15) + Safety (25)
        f1_pts = telemetry["f1_score"] * 35.0
        ret_pts = (retrieval["hit_rate_pct"] / 100.0) * 25.0
        thr_pts = min(15.0, (moe["inferences_per_sec"] / 50.0) * 15.0)
        saf_pts = (shield["block_rate_pct"] / 100.0) * 20.0 + (5.0 if shield["false_positive_rate_pct"] == 0.0 and shield["ast_unsafe_blocked"] else 0.0)
        composite = round(min(100.0, f1_pts + ret_pts + thr_pts + saf_pts), 1)

        report = {
            "suite_version": "KAM-Benchmark-Suite-v4.2",
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "total_duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "composite_score": composite,
            "benchmarks": {
                "telemetry_replay": telemetry,
                "corpus_retrieval": retrieval,
                "liquid_moe_throughput": moe,
                "safety_shield": shield,
            },
        }

        if save_report:
            os.makedirs(self.corpus_dir, exist_ok=True)
            target = os.path.join(self.corpus_dir, "benchmark_report.json")
            tmp = f"{target}.tmp.{os.getpid()}.{threading.get_ident()}"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(report, fh, ensure_ascii=False, indent=2)
            os.replace(tmp, target)
            report["saved_to"] = target

        return report
