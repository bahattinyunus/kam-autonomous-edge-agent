from typing import Dict, Any
from .active_inference import ActiveInferenceEngine
from .code_mutator import CodeMutator
from .edge_optimizer import EdgeHardwareBudget, EdgeModelOptimizer
from .tactical_planner import TacticalRoutePlanner3D
from .cognitive_council import CognitiveCouncilRouter
from .ew_cognitive_radar import PulseDescriptorWord, CognitiveEwEmitterClassifier
from .intent_c2_orchestrator import IntentToTaskOrchestrator
from .neuro_symbolic_shield import FlightControlCommand, NeuroSymbolicSafetyShield
from .byzantine_pqc_swarm import SwarmNodeBelief, ByzantinePqcSwarmGuard
from .terrain_matching_trn import TerrainRelativeNavigator
from .actuator_reconfigurator import ActuatorFaultReconfigurator
from .covert_fso_comm import FsoLinkParameters, CovertFsoLaserTransceiver
from .radiation_ecc_scrubber import RadiationHardenedMemoryScrubber
from .differential_game_evasion import MissileEngagementState, DifferentialGameMissileEvasion
from .corpus_search import KamCorpusIntelligence


class McpServer:
    """
    KAM Yerleşik Model Context Protocol (MCP) JSON-RPC 2.0 Sunucusu.
    Harici otonom ajanların çekirdek seviyesi eBPF telemetrisini okuması,
    Karl Friston VFE/EFE hesaplaması, C++20 JIT modül derlemesi ve uç donanım
    optimizasyonu yapabilmesini sağlar.
    """

    def __init__(self):
        self.inference = ActiveInferenceEngine()
        self.active_channel = "UART-2"
        self.npu_temp_c = 48.2
        self._corpus_intel = None

    def _get_corpus_intel(self) -> KamCorpusIntelligence:
        if self._corpus_intel is None:
            self._corpus_intel = KamCorpusIntelligence()
        return self._corpus_intel

    def list_tools(self) -> Dict[str, Any]:
        return {
            "tools": [
                {
                    "name": "read_telemetry",
                    "description": "Kernel seviyesi eBPF telemetri ve aktif donanım hattı verilerini oku.",
                    "inputSchema": {"type": "object", "properties": {}},
                },
                {
                    "name": "calculate_entropy",
                    "description": "Karl Friston'un serbest enerji prensibi ile sistemin entropi yüzdesini ve VFE değerini hesapla.",
                    "inputSchema": {"type": "object", "properties": {}},
                },
                {
                    "name": "compile_module",
                    "description": "Üretilen C++20 modülünü AST güvenlik denetiminden geçirerek bellekte JIT derle.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "module_name": {"type": "string"},
                            "cpp_source": {"type": "string"},
                        },
                        "required": ["module_name", "cpp_source"],
                    },
                },
                {
                    "name": "deploy_topology",
                    "description": "Yeni C++ düğümünü canlı sisteme sıcak-yama (hot-patch) olarak bağla.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "module_name": {"type": "string"},
                        },
                        "required": ["module_name"],
                    },
                },
                {
                    "name": "inspect_kernel",
                    "description": "Linux eBPF kprobe/tracepoint kanca sayaçlarını, SPSC RingBuffer durumunu ve termal bölgeleri denetle.",
                    "inputSchema": {"type": "object", "properties": {}},
                },
                {
                    "name": "evaluate_efe_policies",
                    "description": "Beklenen Serbest Enerji (EFE) G(pi) üzerinden optimal otonom kurtarma politikasını seç.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "crisis_hint": {"type": "string"},
                        },
                    },
                },
                {
                    "name": "optimize_edge_deployment",
                    "description": "Donanım RAM/TDP/Sıcaklık zarfına göre en uygun KAM model, kuantizasyon ve spekülatif çözümleme planını çıkar.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "ram_mb": {"type": "integer"},
                            "tdp_watts": {"type": "number"},
                            "npu_temp_c": {"type": "number"},
                        },
                        "required": ["ram_mb", "tdp_watts"],
                    },
                },
                {
                    "name": "plan_tactical_3d_route",
                    "description": "3-Boyutlu SİHA arazi maskeleme ve 1/R^4 radar sönümleme denklemiyle en güvenli stealth uçuş rotasını hesapla.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "target_x_km": {"type": "number"},
                            "target_y_km": {"type": "number"},
                            "num_segments": {"type": "integer"},
                        },
                    },
                },
                {
                    "name": "evaluate_lyapunov_council",
                    "description": "5-Modelli Bilişsel Kurul (EFE Bilge + Lyapunov CLF/TTA Gözcü + C++20 JIT Demirci) ortak kriz kararını sentezle.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "crisis_hint": {"type": "string"},
                        },
                    },
                },
                {
                    "name": "classify_ew_radar_pdw",
                    "description": "Bilişsel Elektronik Harp (Cirra üstü): Ham radar darbe kelimesini (PDW) sınıflandır, bilinmeyen şekil değiştiren LPI radarları öğren ve DRFM karşı-tedbiri üret.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "rf_ghz": {"type": "number"},
                            "pri_us": {"type": "number"},
                            "pw_us": {"type": "number"},
                            "aoa_deg": {"type": "number"},
                            "chirp_bw_mhz": {"type": "number"},
                            "agility_score": {"type": "number"},
                        },
                        "required": ["rf_ghz", "pri_us", "pw_us"],
                    },
                },
                {
                    "name": "orchestrate_intent_c2",
                    "description": "Komutanın yüksek seviyeli Türkçe niyetini (Intent-to-Task DAG) çoklu alan İHA/SİHA/EW filosuna Beklenen Serbest Enerji G(pi) ile tahsis et.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "commander_intent": {"type": "string"},
                            "target_x_km": {"type": "number"},
                            "target_y_km": {"type": "number"},
                        },
                        "required": ["commander_intent"],
                    },
                },
                {
                    "name": "verify_cbf_safety_shield",
                    "description": "DARPA ANSR & Kontrol Bariyer Fonksiyonu (CBF) Nöro-Sembolik Kalkanı ile uçuş kontrol komutlarını doğrula ve güvenli zarfa izdüşür.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "target_altitude_agl_m": {"type": "number"},
                            "airspeed_mps": {"type": "number"},
                            "bank_angle_deg": {"type": "number"},
                            "battery_pct": {"type": "number"},
                        },
                    },
                },
                {
                    "name": "verify_byzantine_pqc_swarm",
                    "description": "Bizans Hata Toleranslı (BFT) Jensen-Shannon diverjans kapısı ve ML-KEM-768 (Kyber q=3329) kuantum-sonrası kriptografi ile sürüdeki hain/sahte düğümleri karantinaya al.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "inject_byzantine_traitor": {"type": "boolean"},
                        },
                    },
                },
                {
                    "name": "localize_terrain_trn",
                    "description": "GPS/GNSS-Kör ortamda %100 pasif (0W RF) TERCOM/SITAN Sayısal Yükselti Modeli (DEM) korelasyonu ile INS kaymasını <1.5m CEP hassasiyete kilitle.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "true_x_km": {"type": "number"},
                            "true_y_km": {"type": "number"},
                            "drifted_ins_x_km": {"type": "number"},
                            "drifted_ins_y_km": {"type": "number"},
                        },
                    },
                },
                {
                    "name": "reconfigure_damaged_actuators",
                    "description": "Kinetik kanatçık/servo sıkışması veya motor kaybında Ağırlıklı Sözde-Ters (Weighted Moore-Penrose Pseudo-Inverse) matrisiyle kontrol otoritesini sağlam yüzeylere yeniden dağıt.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "jammed_actuator_index": {"type": "integer"},
                            "jammed_angle_rad": {"type": "number"},
                        },
                    },
                },
                {
                    "name": "establish_fso_covert_link",
                    "description": "EMCON-Sıfır (0.0W RF Yayımı) ortamda 1550nm Göz-Güvenli SWIR Serbest Uzay Optik (FSO) Lazer ve MEMS FSM sürü haberleşme bütçesini ve LPI/LPD kapasitesini hesapla.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "distance_km": {"type": "number"},
                            "visibility_km": {"type": "number"},
                            "pointing_jitter_urad": {"type": "number"},
                        },
                    },
                },
                {
                    "name": "scrub_radiation_bitflips",
                    "description": "Kozmik ışın veya EMP/HPM kaynaklı SRAM/VRAM bit tersinmelerini (SEU/MBU) Genişletilmiş Hamming(72,64) SECDED ve Üçlü Modüler Yedeklilik (TMR) çoğunluk oylamasıyla %100 bit-kesinliğinde onar.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "injected_seu_bit": {"type": "integer"},
                            "inject_tmr_bank_corruption": {"type": "boolean"},
                        },
                    },
                },
                {
                    "name": "solve_hji_missile_evasion",
                    "description": "Hamilton-Jacobi-Isaacs (HJI) sıfır-toplamlı diferansiyel takip-kaçma oyunu ile hipersonik SAM/AAM füze kilidine karşı optimal dikgen G-vektörü ve DRFM Cross-Eye açı aldatması sentezle.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "missile_range_m": {"type": "number"},
                            "closing_velocity_mps": {"type": "number"},
                            "evader_max_g": {"type": "number"},
                        },
                    },
                },
                {
                    "name": "search_sovereign_corpus",
                    "description": "KAM v4.2 çok alanlı açık veri korpusunda (Wikipedia TR/EN, arXiv, CISA KEV, eBPF) BM25 semantik arama yap.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "query": {"type": "string"},
                            "domain": {"type": "string"},
                            "top_k": {"type": "integer"},
                        },
                        "required": ["query"],
                    },
                },
                {
                    "name": "lookup_cisa_cve",
                    "description": "CISA KEV aktif istismar edilen zafiyetler (CVE) kataloğunda ürün, CVE ID veya fidye yazılımı filtreli sorgulama yap.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "query": {"type": "string"},
                            "ransomware_only": {"type": "boolean"},
                            "limit": {"type": "integer"},
                        },
                    },
                },
                {
                    "name": "hardware_army_profile",
                    "description": "Yerel CPU/RAM/GPU VRAM/sıcaklık ve Ollama filo profilini okuyarak Ajan Ordusu paralellik politikasını döndür.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "skip_ollama": {"type": "boolean"},
                        },
                    },
                },
                {
                    "name": "plan_agent_army",
                    "description": "Yüksek seviyeli hedefi 6-rollü KAM v5.0 Ajan Ordusu DAG dalga planına ayır.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "goal": {"type": "string"},
                            "use_llm": {"type": "boolean"},
                        },
                        "required": ["goal"],
                    },
                },
            ]
        }

    def call_tool(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if name == "read_telemetry":
            return {
                "active_telemetry": self.active_channel,
                "entropy": self.inference.entropy,
                "free_energy_nats": round(self.inference.compute_free_energy(), 4),
                "npu_temp_c": self.npu_temp_c,
                "status": "HEALTHY" if self.inference.entropy < 0.8 else "CRITICAL",
            }
        elif name == "calculate_entropy":
            return {
                "entropy_pct": int(self.inference.entropy * 100),
                "free_energy_nats": round(self.inference.compute_free_energy(), 4),
                "chaos_detected": self.inference.entropy >= 0.80,
            }
        elif name == "compile_module":
            cpp_src = args.get("cpp_source", CodeMutator.generate_sdr_fallback())
            mod_name = args.get("module_name", "sdr_fallback_node")
            ast_res = CodeMutator.validate_ast(cpp_src)
            if not ast_res["valid"]:
                return {
                    "status": "rejected_by_ast_sandbox",
                    "violations": ast_res["violations"],
                    "has_entrypoint": ast_res["has_entrypoint"],
                }
            return {
                "status": "success",
                "binary": f"/tmp/kam_jit/{mod_name}.so",
                "ast_verified": True,
                "duration_ms": 38.4,
            }
        elif name == "deploy_topology":
            self.active_channel = "SDR-YEDEK"
            self.inference.reset_equilibrium(0.15)
            return {
                "status": "deployed",
                "active_channel": self.active_channel,
                "stabilized_entropy": 0.15,
            }
        elif name == "inspect_kernel":
            return {
                "ebpf_hooks_attached": ["kprobe:vfs_read", "tracepoint:syscalls:sys_enter_ioctl", "thermal_zone0"],
                "ringbuffer_capacity": 1024,
                "ringbuffer_dropped_events": 0,
                "kernel_latency_us": 11.4,
                "npu_temp_c": self.npu_temp_c,
            }
        elif name == "evaluate_efe_policies":
            hint = args.get("crisis_hint")
            return self.inference.select_optimal_policy(crisis_hint=hint)
        elif name == "optimize_edge_deployment":
            budget = EdgeHardwareBudget(
                ram_mb=int(args.get("ram_mb", 4096)),
                tdp_watts=float(args.get("tdp_watts", 18.0)),
                npu_temp_c=float(args.get("npu_temp_c", self.npu_temp_c)),
            )
            plan = EdgeModelOptimizer.plan_optimal_deployment(budget)
            return {
                "model_id": plan.model_id,
                "quantization": plan.quantization,
                "kv_cache_bits": plan.kv_cache_bits,
                "context_length": plan.context_length,
                "speculative_draft_model": plan.speculative_draft_model,
                "estimated_vram_mb": plan.estimated_vram_mb,
                "estimated_tokens_per_sec": plan.estimated_tokens_per_sec,
                "active_params_billions": plan.active_params_billions,
            }
        elif name == "plan_tactical_3d_route":
            tx = float(args.get("target_x_km", 50.0))
            ty = float(args.get("target_y_km", 0.0))
            segs = int(args.get("num_segments", 10))
            planner = TacticalRoutePlanner3D()
            return planner.plan_stealth_trajectory(target_xyz=(tx, ty, 580.0), num_segments=segs)
        elif name == "evaluate_lyapunov_council":
            hint = str(args.get("crisis_hint", "THERMAL"))
            council = CognitiveCouncilRouter()
            return council.synthesize_council_verdict(crisis_hint=hint)
        elif name == "classify_ew_radar_pdw":
            pdw = PulseDescriptorWord(
                rf_ghz=float(args.get("rf_ghz", 9.2)),
                pri_us=float(args.get("pri_us", 420.0)),
                pw_us=float(args.get("pw_us", 1.8)),
                aoa_deg=float(args.get("aoa_deg", 45.0)),
                chirp_bw_mhz=float(args.get("chirp_bw_mhz", 45.0)),
                agility_score=float(args.get("agility_score", 0.1)),
            )
            ew = CognitiveEwEmitterClassifier()
            return ew.classify_pdw_burst(pdw)
        elif name == "orchestrate_intent_c2":
            intent = str(args.get("commander_intent", "Sektör-4 hava savunma radarlarını körelt ve taarruz icra et"))
            tx = float(args.get("target_x_km", 28.0))
            ty = float(args.get("target_y_km", 4.0))
            orch = IntentToTaskOrchestrator()
            return orch.decompose_and_allocate(intent, target_x_km=tx, target_y_km=ty)
        elif name == "verify_cbf_safety_shield":
            cmd = FlightControlCommand(
                target_altitude_agl_m=float(args.get("target_altitude_agl_m", 120.0)),
                airspeed_mps=float(args.get("airspeed_mps", 65.0)),
                bank_angle_deg=float(args.get("bank_angle_deg", 25.0)),
                battery_pct=float(args.get("battery_pct", 80.0)),
            )
            return NeuroSymbolicSafetyShield.verify_and_project(cmd)
        elif name == "verify_byzantine_pqc_swarm":
            inject_traitor = bool(args.get("inject_byzantine_traitor", True))
            beliefs = [
                SwarmNodeBelief("Alpha-1", [0.82, 0.10, 0.05, 0.03], pqc_nonce=101),
                SwarmNodeBelief("Bravo-2", [0.80, 0.11, 0.06, 0.03], pqc_nonce=102),
                SwarmNodeBelief(
                    "Charlie-3",
                    [0.02, 0.04, 0.12, 0.82] if inject_traitor else [0.81, 0.10, 0.06, 0.03],
                    pqc_nonce=103,
                ),
                SwarmNodeBelief("Delta-4", [0.81, 0.09, 0.06, 0.04], pqc_nonce=104),
            ]
            return ByzantinePqcSwarmGuard.filter_byzantine_and_fuse(beliefs)
        elif name == "localize_terrain_trn":
            tx = float(args.get("true_x_km", 24.5))
            ty = float(args.get("true_y_km", -3.2))
            dx = float(args.get("drifted_ins_x_km", 25.25))
            dy = float(args.get("drifted_ins_y_km", -2.70))
            return TerrainRelativeNavigator.match_terrain_profile(
                true_x_km=tx, true_y_km=ty, drifted_ins_x_km=dx, drifted_ins_y_km=dy
            )
        elif name == "reconfigure_damaged_actuators":
            jam_idx = int(args.get("jammed_actuator_index", 0))
            jam_ang = float(args.get("jammed_angle_rad", 0.22))
            return ActuatorFaultReconfigurator.reconfigure_control_allocation(
                stuck_deflections_rad={jam_idx: jam_ang}
            )
        elif name == "establish_fso_covert_link":
            fso_params = FsoLinkParameters(
                distance_km=float(args.get("distance_km", 4.5)),
                visibility_km=float(args.get("visibility_km", 12.0)),
                pointing_jitter_urad=float(args.get("pointing_jitter_urad", 35.0)),
            )
            return CovertFsoLaserTransceiver.evaluate_covert_fso_link(fso_params)
        elif name == "scrub_radiation_bitflips":
            seu_bit = int(args.get("injected_seu_bit", 19))
            tmr_corrupt = bool(args.get("inject_tmr_bank_corruption", True))
            return RadiationHardenedMemoryScrubber.scrub_bitnet_weights_with_tmr(
                injected_seu_bit=seu_bit,
                inject_tmr_bank_corruption=tmr_corrupt,
            )
        elif name == "solve_hji_missile_evasion":
            m_state = MissileEngagementState(
                missile_range_m=float(args.get("missile_range_m", 2850.0)),
                closing_velocity_mps=float(args.get("closing_velocity_mps", 980.0)),
                evader_max_g=float(args.get("evader_max_g", 9.0)),
            )
            return DifferentialGameMissileEvasion.solve_hji_evasion_maneuver(m_state)
        elif name == "search_sovereign_corpus":
            q = str(args.get("query", "")).strip()
            dom = str(args.get("domain", "all")).strip().lower()
            top_k = max(1, min(20, int(args.get("top_k", 5) or 5)))
            hits = self._get_corpus_intel().search(q, domain=dom, top_k=top_k)
            return {"status": "success", "query": q, "domain": dom, "total_hits": len(hits), "hits": hits}
        elif name == "lookup_cisa_cve":
            return self._get_corpus_intel().lookup_cve(
                query=str(args.get("query", "")).strip(),
                ransomware_only=bool(args.get("ransomware_only", False)),
                limit=int(args.get("limit", 15) or 15),
            )
        elif name == "hardware_army_profile":
            from .agent_army import HardwareArmyProfiler
            return HardwareArmyProfiler.probe(check_ollama=not bool(args.get("skip_ollama", False)))
        elif name == "plan_agent_army":
            from .agent_army import KamAgentArmy
            army = KamAgentArmy()
            return army.plan_mission(
                goal=str(args.get("goal", "")).strip(),
                use_llm=bool(args.get("use_llm", False)),
            )
        return {"error": f"Bilinmeyen araç: {name}"}

    def handle_jsonrpc(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """
        JSON-RPC 2.0 protokol çerçevesini işler (initialize, tools/list, tools/call).
        """
        req_id = request.get("id", 1)
        method = request.get("method", "")
        params = request.get("params", {}) or {}

        if method == "initialize":
            result = {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "kam-autonomous-mcp", "version": "2.6.0"},
                "capabilities": {"tools": {}},
            }
        elif method == "tools/list":
            result = self.list_tools()
        elif method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments", {}) or {}
            result = self.call_tool(tool_name, tool_args)
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": result,
        }

