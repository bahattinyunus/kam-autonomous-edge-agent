> *“İnsan bu dünyaya ilim ve dua vasıtasıyla tekemmül etmek için gelmiştir.”*  
> — **Bediüzzaman Said Nursî**

<p align="center">
  <img src="assets/kam_readme_hero.jpg" alt="KAM — Sovereign Autonomous Cognitive OS" width="100%" />
</p>

<h1 align="center">K A M</h1>

<p align="center">
  <strong>%100 Yerel Egemen Bilişsel Zihin, Otonom Bilgisayar Ajanı ve Kendi Kendini Onaran Uç Sistem İşletim Motoru</strong>
</p>

<p align="center">
  <em>Sovereign Air-Gapped AI OS &bull; 6-Step ReAct/CodeAct Computer Control &bull; Multimodal Vision &bull; Hot-Loadable Plugins &bull; Karl Friston Active Inference &bull; Linux eBPF (&lt;12 μs) &bull; In-Memory C++20 JIT (41.2 ms) &bull; BitNet b1.58 RK4 Liquid-SSM</em>
</p>

<p align="center">
  <a href="https://huggingface.co/bahattinyunus"><img src="https://img.shields.io/badge/Hugging_Face-8_Sovereign_Models-FFD21E?style=flat-square&logo=huggingface&logoColor=black" alt="Hugging Face Fleet" /></a>
  <img src="https://img.shields.io/badge/Release-v5.0_Agent_Army_OS-0EA5E9?style=flat-square" alt="Release v5.0" />
  <img src="https://img.shields.io/badge/Open--Data_Corpus-1%2C651_Records-8B5CF6?style=flat-square" alt="Open-Data Corpus 1,651 Records" />
  <img src="https://img.shields.io/badge/Runtime-Air--Gapped_%7C_100%25_Local-0B0F19?style=flat-square" alt="Air-Gapped" />
  <img src="https://img.shields.io/badge/Core-C%2B%2B20_JIT_%C2%B7_eBPF_%3C12%CE%BCs-38BDF8?style=flat-square" alt="C++20 JIT and eBPF" />
  <img src="https://img.shields.io/badge/Tests-107%2F107_Passing-10B981?style=flat-square" alt="Tests Passing" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-334155?style=flat-square" alt="Apache 2.0" /></a>
</p>

<p align="center">
  <em>"Dirlik nizamdadır; nizam ise aklın ve dirayetin bekçiliğindedir."</em> — <strong>Dede Korkut</strong><br/>
  <em>"To survive is to bound surprise, and to bound surprise is to minimize free energy."</em> — <strong>Karl Friston</strong>
</p>

---

<p align="center">
  <a href="#1-vizyon-ve-felsefi-mimari">Vizyon</a> &middot;
  <a href="#2-hangi-modelleri-nasıl-geliştirdik">Model Filosu</a> &middot;
  <a href="#3-5-katmanlı-sistem-mimarisi">Sistem Mimarisi</a> &middot;
  <a href="#4-otonom-bilgisayar-hâkimiyeti-multimodal--eklentiler">Otonom Ajan & Eklentiler</a> &middot;
  <a href="#5-çekirdek-seviyesi-öz-onarım-ebpf--c20-jit--matematik">eBPF &amp; C++20 JIT</a> &middot;
  <a href="#6-taktik-savunma-elektronik-harp--15-kriz-simülatörü">Savunma &amp; 15 Kriz</a> &middot;
  <a href="#7-quiet-power-arayüzler--rest-api-referansı">Arayüz &amp; API</a> &middot;
  <a href="#8-donanım-katmanları-hızlı-başlangıç--doğrulama">Hızlı Başlangıç</a>
</p>

---

## 1. Vizyon ve Felsefi Mimari

**KAM (v4.2 Sovereign OS)**; harici bulut sunucularına, ücretli API'lere veya yer kontrol istasyonlarına tek bir bayt göndermeden çalışan, **yerel çok-modelli bilişsel zihni**, **tam yetkili otonom bilgisayar ajanını**, **Karl Friston Aktif Çıkarım ($F \to 0$) matematiğini** ve **bellek-içi C++20 JIT öz-onarımını** tek bir deterministik çekirdekte birleştiren egemen yapay zekâ işletim motorudur.

Kadim Türk hikmet geleneğindeki kavramlar KAM'da süsleyici birer metafor değil, doğrudan **modern sibernetik ve sistem mühendisliğinin somut mimari karşılıklarıdır**:

| Hikmet Kavramı | Sibernetik & Matematik Karşılığı | KAM Sistemindeki Somut Uygulama |
| :--- | :--- | :--- |
| **Kam (Bilge İrade)** | Çok-Modelli Bilişsel Ajan | `kam:apex` (Qwen3-8B), 5-modelli **Bilişsel Kurul (`kam:council`)** ve 4 dinamik **Persona profili** |
| **Kut (Varoluş İradesi)** | Negatif Entropi (*Negentropy*) | Elektronik harp, GNSS karartması ve donanım kaybında görev bekâsını koruyan epistemik irade |
| **Dirlik (İç Nizam)** | Allostaz & Homeostaz ($F \to 0$) | Karl Friston Varyasyonel Serbest Enerjisinin ($F$) ve Shannon Entropisinin ($S$) asgariye indirilmesi |
| **Basiret (Öngörü)** | Dinamik Zaman Sabiti $\tau(t)$ & EFE | RK4 Sıvı-SSM zaman sabiti bükülmesi ve çok ufuklu Beklenen Serbest Enerji $G(\pi)$ seçimi |
| **Dirayet (Öz-Onarım)** | Canlı Kod Mutasyonu (*Hot-Patch*) | İki aşamalı AST Sandbox + `memfd_create` bellek-içi **C++20 JIT** (`41.2 ms`) sıcak-yama |
| **Töre ve Kaide** | Deterministik Bellek & Kalkan | C++20 `MemoryArena`, DARPA ANSR **CBF ($h(\mathbf{x}) \ge 0$)** ve `HostSafetyShield` yıkım kalkanı |

---

## 2. Hangi Modelleri Nasıl Geliştirdik?

<p align="center">
  <img src="assets/kam_banner_fleet_council.jpg" alt="KAM 5-Model Cognitive Council & 8-Model Sovereign Fleet" width="100%" />
</p>

KAM tek bir monolitik modele mahkûm değildir; **3 farklı geliştirme hattından** oluşan **8-modelli egemen bir filo** üzerine kuruludur:

### A. Özelleştirilmiş Yerel GGUF Komuta Filosu (7 Model — `20.83 GB`)
Açık ağırlıklı temel modeller (**Qwen3-8B**, **Qwen2.5-7B**, **DeepSeek-R1-7B**, **Qwen2.5-Coder-7B** ve **1.5B** mikro-uç sürümleri), ham hâlde bırakılmayıp 3 katmanlı yerel derleme hattından geçirilmiştir:
1. **Anayasa & Few-Shot Persona Derlemesi (`models/Modelfile.*`):** `scripts/train_kam_persona.py` ve `scripts/compile_advanced_turkish_brain.py` ile her modele öz Türkçe belâgat anayasası, `<codeact>` / `<tool_call>` bilgisayar icra protokolü ve RTX 5060 (8 GB VRAM) için optimize edilmiş parametreler (`num_ctx=16384`, `num_gpu=99`, `keep_alive=30m`) gömülür.
2. **BM25/TF-IDF Bilgi Motoru & Uzun Süreli Epizodik Hafıza:** Modeller `data/kam_lore_dataset.json`, `data/kam_master_dataset.json` ve `data/kam_turkish_intelligence_corpus.json` üzerinden nadir-terim ağırlıklı BM25/TF-IDF doğrulaması alır; kullanıcının `"hatırla: ..."` / `"unutma: ..."` ifadelerini `data/kam_episodic_memory.json` dosyasına kalıcı olarak mühürler.
3. **5-Modelli Bilişsel Kurul (`kam:council`):** `python/kam/cognitive_council.py` gelen istemi milisaniyede sınıflandırarak en yetkin uzmana yönlendirir:
   - Kod, C++20, Python, eBPF, kabuk → **`kam:coder`**
   - Matematiksel ispat, taktik optimizasyon, `<think>` derin akıl yürütme → **`kam:r1`**
   - Görsel analiz (`[EKLİ GÖRSEL:]` / ekran görüntüsü) → **`qwen2.5vl:7b`** *(yedek: `kam:apex`)*
   - Komuta, felsefe, duru Türkçe diyalog → **`kam:7b`** / **`kam:apex`**
   - Termal stres (`>85°C`) veya `≤2 GB` RAM sınırı → **`kam:r1-nano`** / **`kam:coder-nano`** / **`kam:1.5b`**

### B. Sıfırdan Eğitilen Özel Nöral Çekirdek (`KAM-Edge-MoE-v2` — BitNet b1.58)
Büyük dil modellerinin sığmadığı mikro-İHA'lar ve mikrosaniyelik refleks kararları için **sıfırdan tasarlanıp eğitilen** özel sinir ağıdır (`python/kam/models/liquid_moe.py` & `scripts/train_edge_apex_bitnet.py`):
- **Tri-Hybrid Omurga:** Kapılı Kısa Evrişim (`Conv1D`) + Kayan Pencere Dikkat (`SWA`) + 4. Derece Runge-Kutta (`RK4`) Sürekli Zamanlı Sıvı Sinir Ağı (`LTC ODE`).
- **8 Seyrek Uzmanlı MoE (Top-2):** Her döngüde donanım durumuna göre yalnızca 2 uzman aktif edilir.
- **BitNet b1.58 Üçlü Ağırlıklar (`{-1, 0, +1}`):** Kayan nokta çarpımını tam sayı toplama/çıkarmaya indirgeyerek `10.13x` bellek sıkıştırması ve `4.6x` enerji tasarrufu sağlar (`models/kam_edge_apex_b158.bin`, 848 parametre).

### C. 8 Resmi Hugging Face Deposu

| Model | Temel / Mimari | Boyut | Rol ve Uzmanlık | Tek Satırda Çalıştır |
| :--- | :--- | :---: | :--- | :--- |
| [**`kam:apex`**](https://huggingface.co/bahattinyunus/kam-apex-8b-gguf) | Qwen3-8B | `5.20 GB` | **Başbuğ:** Hibrit `<think>` ana komuta & ajan zihni (`%100 GPU`) | `ollama run hf.co/bahattinyunus/kam-apex-8b-gguf` |
| [**`kam:7b`**](https://huggingface.co/bahattinyunus/kam-7b-gguf) | Qwen2.5-7B | `4.68 GB` | **Ulu Kam:** 16K bağlamlı duru Türkçe & Aktif Çıkarım | `ollama run hf.co/bahattinyunus/kam-7b-gguf` |
| [**`kam:r1`**](https://huggingface.co/bahattinyunus/kam-r1-gguf) | DeepSeek-R1-7B | `4.68 GB` | **Baş Bilge:** `<think>` CoT muhakeme, CLF/CBF matematiksel ispat | `ollama run hf.co/bahattinyunus/kam-r1-gguf` |
| [**`kam:coder`**](https://huggingface.co/bahattinyunus/kam-coder-7b-gguf) | Qwen2.5-Coder-7B | `4.68 GB` | **Ulu Demirci:** C++20 JIT, Linux eBPF, CUDA & sistem mimarisi | `ollama run hf.co/bahattinyunus/kam-coder-7b-gguf` |
| [**`kam:r1-nano`**](https://huggingface.co/bahattinyunus/kam-r1-nano-1.5b-gguf) | DeepSeek-R1-1.5B | `1.10 GB` | **Taktik Bilge:** Kısıtlı donanım (`>85°C`, 1.5 GB RAM) CoT | `ollama run hf.co/bahattinyunus/kam-r1-nano-1.5b-gguf` |
| [**`kam:coder-nano`**](https://huggingface.co/bahattinyunus/kam-coder-nano-1.5b-gguf) | Qwen2.5-Coder-1.5B | `986 MB` | **Taktik Demirci:** Mikro-uç AST-güvenli C++20 JIT sentezi | `ollama run hf.co/bahattinyunus/kam-coder-nano-1.5b-gguf` |
| [**`kam:1.5b`**](https://huggingface.co/bahattinyunus/kam-1.5b-edge-gguf) | Qwen2.5-1.5B | `986 MB` | **Uç Gözcü:** Ultra-hafif uç zihin & `3.53x` spekülatif taslak | `ollama run hf.co/bahattinyunus/kam-1.5b-edge-gguf` |
| [**`KAM-Edge-MoE`**](https://huggingface.co/bahattinyunus/kam-edge-moe-b158) | RK4 Liquid-SSM MoE | `848 Param` | **Refleks Çekirdek:** Sıfırdan eğitilmiş BitNet b1.58 `{-1,0,+1}` | `python scripts/train_edge_apex_bitnet.py` |

---

## 3. 5 Katmanlı Sistem Mimarisi

<p align="center">
  <img src="assets/kam_readme_architecture.jpg" alt="KAM 5-Layer Sovereign System Architecture" width="100%" />
</p>

```text
┌─────────────────────────────────────────────────────────────────────────────────┐
│  KATMAN 1 · ARAYÜZ & KOMUTA                                                    │
│  Quiet Power Web UI (HTML5/SSE) · PyQt6 Native Desktop · CLI · JSON-RPC 2.0 MCP│
└────────────────────────────────────────┬────────────────────────────────────────┘
                                         ▼
┌─────────────────────────────────────────────────────────────────────────────────┐
│  KATMAN 2 · BİLİŞSEL ZİHİN, PERSONA & BELLEK (python/kam/real_llm.py)          │
│  • 6-Adımlı ReAct + CodeAct Kendini Onaran Döngü   • 4 Dinamik Persona Profili │
│  • Multimodal Görsel (Ollama Vision / Gemini)      • BM25 RAG & Epizodik Hafıza│
│  • 5-Modelli Bilişsel Kurul (cognitive_council.py) • 16K Bağlam & Abort İptal  │
└────────────────────┬────────────────────────────────────────┬───────────────────┘
                     ▼                                        ▼
┌──────────────────────────────────────┐   ┌──────────────────────────────────────┐
│  KATMAN 3 · OTONOM BİLGİSAYAR AJANI  │   │  KATMAN 4 · eBPF & C++20 JIT ÇEKİRDEK│
│  • autonomous_agent.py (40+ Araç)    │   │  • ebpf_hooks/ (<12 μs Telemetri)    │
│    Win32 UIA · Shell · Python · Web  │   │  • active_inference.py (VFE F, EFE G)│
│  • plugin_manager.py (plugins/*.py)  │   │  • lyapunov_controller.py (CLF V, V̇)│
│  • scheduler_engine.py (Zamanlayıcı) │   │  • code_mutator.py (AST + 41.2ms JIT)│
│  • workflow_engine.py & audit_engine │   │  • core/ (C++20 MemoryArena & SPSC)  │
│  • HostSafetyShield (Yıkım Kalkanı)  │   └──────────────────┬───────────────────┘
└──────────────────────────────────────┘                      ▼
                                           ┌──────────────────────────────────────┐
                                           │  KATMAN 5 · TAKTİK SAVUNMA & HARP    │
                                           │  EW Radar · C2 DAG · CBF · BFT/PQC   │
                                           │  TRN · Eyleyici · 1550nm FSO · HJI 9G│
                                           └──────────────────────────────────────┘
```

### Repo ve Modül Haritası

| Dizin / Dosya | Görev ve Teknik Detay |
| :--- | :--- |
| `python/kam/real_llm.py` | `UniversalLLMClient`: 6 adımlı ReAct/CodeAct döngüsü, sonsuz-döngü koruması, Multimodal Base64 görsel enjeksiyonu, 4 Persona, otomatik epizodik bellek yakalama (`"hatırla:"`) ve akış hızı telemetrisi |
| `python/kam/autonomous_agent.py` | `KamAutonomousAgent`: Win32 `SHGetFolderPathW` gerçek OneDrive/Masaüstü çözümleme, 40+ araç (`run_shell_command`, `execute_python_code`, `smart_workspace_search`, `clipboard_manager`, `system_notification`, `schedule_task`, `capture_and_describe_screen` vb.), araç takma-ad normalizasyonu ve `HostSafetyShield` |
| `python/kam/plugin_manager.py` & `plugins/` | `KamPluginManager`: `plugins/*.py` eklentilerini (`system_pulse`, `git_sentinel`, `env_guard`) symlink/hata izolasyonuyla canlı yükleme ve çalıştırma |
| `python/kam/rag_indexer.py` | `KamWorkspaceRAG`: Çalışma alanı kod/belgeleri için SHA-256 artımlı, Okapi BM25 + 3-gram hibrit semantik RAG indeksleyici (`data/kam_rag_index.json`) |
| `python/kam/checkpoint_vault.py` | `KamCheckpointVault`: `write_file`/`edit_file` öncesi otomatik SHA-256 tekilleştirilmiş dosya anlık görüntüsü, unified diff ve atomik geri yükleme (rollback) kasası |
| `python/kam/mission_planner.py` | `KamMissionPlanner`: Yüksek seviyeli hedefleri EFE azaltım tahminli çok adımlı görev fazlarına (Mission Phases) ayıran otonom planlayıcı & icracı |
| `python/kam/data_harvester.py` & `data/corpus/` | `KamOpenDataHarvester`: Wikipedia TR/EN, arXiv, CISA KEV, 1.000-kare İHA telemetrisi ve 40-imzalı eBPF anomali kataloğunu SHA-256 manifestiyle çeken açık veri toplayıcı (`1,651` kayıt) |
| `python/kam/corpus_search.py` | `KamCorpusIntelligence`: Çok alanlı açık veri korpusu üzerinde ters-indeksli Okapi BM25 arama (`<1 ms`), CVE sorgulama ve telemetri analitiği |
| `python/kam/benchmark_suite.py` | `KamBenchmarkSuite`: Telemetri F1, BM25 isabet/gecikme, Liquid-MoE çıkarım/sn ve Güvenlik Kalkanı nicel değerlendirme paketi |
| `python/kam/scheduler_engine.py` | `KamSchedulerEngine`: `RLock` + atomik JSON (`data/kam_schedules.json`) ile tek seferlik ve periyodik arka plan görevleri |
| `python/kam/workflow_engine.py` & `audit_engine.py` | Çok adımlı DAG iş akışı motoru ve denetim kaydı / `doctor` sistem sağlık tanılama motoru |
| `python/kam/cognitive_council.py` & `knowledge_engine.py` | 5-modelli uzman yönlendirici (Vision & 14B donanım önericisi) ve çalışma zamanı öğrenmeli (`add_runtime_fact`) BM25/TF-IDF bilgi motoru |
| `python/kam/web_server.py` & `web/` | Thread-safe (`RLock`) HTTP/SSE sunucusu + Quiet Power obsidyen Web Komuta Merkezi |
| `python/kam/desktop_app.py` | PyQt6 yerel masaüstü komuta merkezi (60 FPS osiloskop, 15 kriz, sürükle-bırak dosya/görsel, SAPI TTS, `Ctrl+E` export, `Ctrl+R` eklenti yenileme) |
| `core/` · `ebpf_hooks/` · `active_inference/` | C++20 deterministik `MemoryArena`, kilitlenmesiz SPSC `RingBuffer`, Linux eBPF C kancaları ve Aktif Çıkarım C++ çekirdeği |

---

## 4. Otonom Bilgisayar Hâkimiyeti, Multimodal & Eklentiler

<p align="center">
  <img src="assets/kam_v4_multimodal_os.jpg" alt="KAM v4.0 Multimodal Vision & Sovereign OS" width="49%" />
  <img src="assets/kam_v4_plugin_ecosystem.jpg" alt="KAM v4.0 Hot-Loadable Plugin Ecosystem" width="49%" />
</p>

### 6 Adımlı Kendini Onaran ReAct + CodeAct Döngüsü
KAM'a doğal Türkçeyle herhangi bir görev verdiğinde:
1. **Gerçek Ortam Farkındalığı:** Modele işletim sistemi, gerçek Windows OneDrive/Shell32 `DESKTOP` yolu ve `WORKSPACE` dizini doğrudan verilir.
2. **Durum-Korumalı Python (`<codeact>`) & 40+ Araç (`<tool_call>`):** `host.shell()`, `host.sysinfo()`, `host.list_dir()`, `host.smart_search()`, `host.clipboard()`, `host.notify()`, `host.schedule()`, `host.plugin()`, `host.windows()`, `host.click()`, `host.type_text()`, `host.screenshot()` doğrudan çalışır.
3. **Gözlem → Hata Öz-Onarımı → Doğrulama:** Araç çıktısı modele geri beslenir; hata varsa 6 adıma kadar kendini onarıp kanıtlı nihai yanıt üretir.

### 4 Dinamik Persona Profili
| Persona | Kimlik | Kullanım Alanı |
| :--- | :--- | :--- |
| **`sovereign`** | Başbuğ Komuta | Duru Türkçe hikmet, başmühendis kesinliği ve tam otonom komuta *(varsayılan)* |
| **`engineer`** | Başmühendis | Saf C++20, Python, eBPF, performans optimizasyonu ve sıfır gevezelik kod üretimi |
| **`secops`** | Siber Güvenlik | Red-Team / Blue-Team kod denetimi, güvenlik açığı analizi ve sertleştirme |
| **`minimal`** | Yalın Asistan | Ultra-kısa, doğrudan ve madde işaretli hızlı yanıtlar |

### Kendi Eklentini 10 Satırda Yaz (`plugins/*.py`)
`plugins/` klasörüne herhangi bir `.py` dosyası bırakıp `Ctrl+R` veya `POST /api/plugins/reload` dediğinde KAM aracı anında keşfeder:

```python
PLUGIN_META = {
    "name": "my_custom_tool",
    "description": "Özel yerel otomasyon aracı",
    "version": "1.0.0",
}

def run(args: dict) -> dict:
    return {"status": "ok", "echo": args.get("message", "KAM v4.0 aktif")}
```

---

## 5. Çekirdek Seviyesi Öz-Onarım (eBPF + C++20 JIT) & Matematik

<p align="center">
  <img src="assets/kam_banner_kernel_jit.jpg" alt="KAM Linux eBPF & C++20 In-Memory JIT Self-Healing" width="100%" />
</p>

Geleneksel otopilotlar ve gömülü sistemler öngörülmemiş bir donanım kopuşunda (*UART/CAN kaybı, termal pik, sensör aldatması*) **Failsafe Lockup** durumuna geçer. KAM ise 4 matematiksel sütunla çalışma zamanında kendini onarır:

- **Varyasyonel Serbest Enerji ($F$) & Beklenen Serbest Enerji ($G(\pi)$):**
  $$F = D_{\text{KL}}\big(q(\mathbf{s}) \,\|\, p(\mathbf{s})\big) - \mathbb{E}_{q(\mathbf{s})}[\ln p(\mathbf{o} \mid \mathbf{s})], \qquad \pi^* = \arg\min_{\pi} G(\pi)$$
- **Kontrol-Lyapunov Kararlılığı (CLF):**
  $$V(\mathbf{e}, F) > 0, \qquad \dot{V}(\mathbf{e}, F) + \lambda V(\mathbf{e}, F) \le 0$$
- **Nöro-Sembolik Kontrol Bariyer Fonksiyonu (DARPA ANSR CBF):**
  $$h(\mathbf{x}) \ge 0, \qquad \dot{h}(\mathbf{x}, \mathbf{u}) + \alpha_{\text{CBF}}\, h(\mathbf{x}) \ge 0$$
- **Bellek-İçi C++20 JIT Sıcak-Yama (`41.2 ms`):** Linux eBPF kancası (`< 12 μs`) anomalide tetiklenir → İki aşamalı **AST Sandbox** (`system()`, `fork()`, `exec()` yasaklı) doğrulaması yapılır → `memfd_create` üzerinde RAM içinde `-O3` derlenip `dlopen`/`dlsym` ile canlı sürece bağlanır.

---

## 6. Taktik Savunma, Elektronik Harp & 15 Kriz Simülatörü

<p align="center">
  <img src="assets/kam_banner_defense_ew.jpg" alt="KAM Tactical Defense, Cognitive EW & 1550nm FSO Laser Mesh" width="100%" />
</p>

Hem Web arayüzündeki **Sistem** çekmecesinden hem de PyQt6 Masaüstü kokpitinden tek tıkla tetiklenebilen **15 canlı kaos senaryosu ve otonom C++20 kurtarma yaması**:

| # | Kriz Senaryosu | Otonom Algılama | Bellek-İçi C++20 JIT Kurtarma Yaması |
| :---: | :--- | :--- | :--- |
| **I** | **UART-2 Telemetri Kopuşu** | eBPF `vfs_read` kesintisi ($S=\%89$) | `sdr_fallback_node.cpp` — 868 MHz FHSS geçişi |
| **II** | **Elektronik Harp (-95 dBm)** | Geniş bant gürültü tabanı aşımı | `ew_fhss_hopper.cpp` — Altın Oran spektral sıçrama |
| **III** | **92.4 °C Termal Pik** | eBPF `thermal_zone` eşiği | `thermal_vision_fallback.cpp` — INT4-AWQ (`45W → 14.5W`) |
| **IV** | **CAN-0 Veriyolu Spoofing** | Yetkisiz çerçeve (`ID 0x1BA`) | `can_firewall_filter.cpp` — Mikrosaniyede paket karantinası |
| **V** | **GNSS / GPS Spoofing** | Mahalanobis $\chi^2$ kapısı ($d_M > 16$) | `gnss_optical_flow_ekf.cpp` — 200 Hz Optik Akış + Baro EKF |
| **VI** | **Sürü Lideri Kaybı** | Alpha-1 kalp atışı kesintisi | `swarm_raft_leader_handover.cpp` — En düşük $F$'li Bravo-2 lider |
| **VII** | **17.4 GHz LPI Radar Tehdidi** | Çevrimiçi PDW + Dirichlet kümeleme | `ew_drfm_responder.cpp` — 8 sahte hedef & DRFM aldatma |
| **VIII** | **CBF Uçuş Zarfı İhlali** | $h(\mathbf{x}) < 0$ (irtifa/stall/batarya) | `cbf_safety_shield.cpp` — Kuadratik izdüşüm & güvenli RTL |
| **IX** | **Komutan Niyeti (C2)** | Türkçe niyet → 4 aşamalı DAG | `c2_task_executor.cpp` — Heterojen İHA/SİHA EFE tahsisi |
| **X** | **Bizans Sürü İhaneti** | JS-ıraksaması ($D_{JS} > 0.18$) | `byzantine_pqc_guard.cpp` — BFT izolasyon & ML-KEM-768 PQC |
| **XI** | **GPS-Kör INS Kayması** | 901.4 m ölü-hesaplama kayması | `trn_tercom_navigator.cpp` — 0W RF pasif DEM korelasyonu (`%99.47`) |
| **XII** | **Kinetik Kanatçık Sıkışması** | Sol Elevon `+0.22 rad` kilidi | `actuator_mixer_reconfig.cpp` — Sözde-Ters (Moore-Penrose) mikser |
| **XIII** | **EMCON-Sıfır RF Kesintisi** | Düşman SIGINT/ELINT DF tespiti | `fso_laser_mesh_link.cpp` — 1550nm SWIR FSO lazer (`0.0W RF`, 685 Mbps) |
| **XIV** | **Kozmik / EMP Bit-Flip** | eBPF EDAC Bit-19 SEU tespiti | `radiation_tmr_scrubber.cpp` — Hamming(72,64) SECDED & 3-Bank TMR |
| **XV** | **Hipersonik SAM Füze Kilidi** | Terminal PN yaklaşma ($V_c=980$ m/s) | `hji_evasion_maneuver.cpp` — Isaacs HJI 9G tonosu & DRFM Cross-Eye |

---

## 7. Quiet Power Arayüzler & REST API Referansı

<p align="center">
  <img src="assets/kam_readme_cockpit.jpg" alt="KAM Quiet Power Command Center" width="100%" />
</p>

### Arayüz Yetenekleri
- **Quiet Power Web UI (`python web_ui.py`):** Dingin obsidyen tuval, sol gizli **Oturum Geçmişi** (arama + silme + otomatik yedek yükleme), sürükle-bırak dosya & **görsel önizleme**, Türkçe **sesli komut (mikrofon)** + TTS, mesaj bazlı **Kopyala / Yeniden Üret / Hız (`tok/s`)**, HTML/SVG **Canlı Önizleme (`sandbox="allow-scripts"`)**, `Ctrl+K` Komut Paleti, 60 FPS osiloskop ve **Hafıza & Zamanlayıcı & Eklenti** çekmecesi.
- **Yerel PyQt6 Masaüstü (`python desktop_ui.py`):** Varsayılan odak modu + `Ctrl+Shift+S` ile 3 sütunlu telemetri/JIT kokpiti, Persona seçici, sürükle-bırak dosya/görsel, canlı CPU/RAM/GPU alt çubuğu, SAPI TTS (`🔊`), `Ctrl+E` Markdown dışa aktarma ve `Ctrl+R` eklenti yenileme.

### Temel HTTP / SSE API Uç Noktaları (`python/kam/web_server.py`)

| Yöntem | Uç Nokta | İşlev |
| :---: | :--- | :--- |
| `POST` | `/api/chat/stream` | SSE token akışı + 6 adımlı ReAct/CodeAct + istemci kopuşunda `abort_event` iptali |
| `GET/POST/DEL` | `/api/sessions` | Kalıcı çoklu oturum yönetimi (`data/kam_sessions.json`) + `/activate` |
| `POST` | `/api/upload` | Güvenli metin (2 MB) & magic-byte doğrulamalı Base64 görsel (5 MB) yükleme |
| `GET/POST/DEL` | `/api/memories` | Uzun süreli epizodik hafıza CRUD (`data/kam_episodic_memory.json`) |
| `GET/POST/DEL` | `/api/schedules` | Arka plan zamanlayıcı & hatırlatıcı görevleri (`data/kam_schedules.json`) |
| `GET/POST` | `/api/plugins` · `/reload` · `/run` | Sıcak-yüklemeli `plugins/*.py` listeleme, canlı yeniden yükleme ve anlık çalıştırma |
| `GET/POST/DEL` | `/api/rag/status` · `/index` · `/search` | Çalışma alanı SHA-256 artımlı BM25+Trigram RAG indeksleme ve semantik arama |
| `GET/POST/DEL` | `/api/checkpoints` · `/<id>/diff` · `/restore` | Atomik dosya anlık görüntü (snapshot) alma, unified diff ve tek tıkla geri yükleme |
| `GET/POST` | `/api/missions` · `/plan` · `/execute` | Otonom çok adımlı görev ayrıştırma, dry-run planlama ve canlı icra |
| `GET/POST` | `/api/corpus/stats` · `/cve` · `/search` · `/verify` · `/harvest` | Açık veri korpusu BM25 arama, CISA KEV CVE sorgusu, SHA-256 doğrulama ve canlı veri çekme |
| `POST` | `/api/benchmark/run` | Telemetri F1, BM25 hız, Liquid-MoE throughput ve güvenlik kalkanı nicel benchmark koşumu |
| `GET/POST` | `/api/personas` | 4 dinamik Persona profili (`sovereign`, `engineer`, `secops`, `minimal`) |
| `GET/POST` | `/api/workflows` | Otonom sistem iş akışı makroları (`system_health_audit`, `repo_code_audit`, `network_security_scan`) |
| `GET` | `/api/telemetry` · `/api/doctor` | Gerçek CPU/RAM/GPU + Aktif Çıkarım telemetrisi ve sistem sağlık raporu |
| `GET` | `/api/export_chat` | Aktif sohbeti `.md` veya `?format=json` olarak dışa aktarma |

---

## 8. Donanım Katmanları, Hızlı Başlangıç & Doğrulama

### Önerilen Donanım Katmanları (`recommend_model_for_hardware`)

| Donanım Profili | Önerilen Model | Bağlam (`num_ctx`) | Çalışma Modu |
| :--- | :--- | :---: | :--- |
| **8 GB VRAM + 64 GB RAM** *(RTX 5060 + Ryzen 9)* | `kam:apex` (Qwen3-8B) / `kam:council` | `16,384` | `%100 GPU` (isteğe bağlı 14B hibrit) |
| **12–24 GB VRAM** *(RTX 4070 Ti / 4090 / 5090)* | `qwen3:14b` / `qwen2.5-coder:14b` | `32,768` | `%100 GPU` tam filo |
| **1–2 GB RAM / 5W TDP** *(Jetson Nano / Mikro-İHA)* | `kam:1.5b` + `KAM-Edge-MoE` (BitNet b1.58) | `4,096` | Ultra-düşük güç refleks |

### Kurulum ve Başlatma

```bash
git clone https://github.com/bahattinyunus/kam.git
cd kam

# 1. Quiet Power Web Komuta Merkezi & Ajan Ordusu (http://127.0.0.1:8080)
python web_ui.py

# 2. Yerel PyQt6 Masaüstü Uygulaması
python desktop_ui.py

# 3. KAM v5.0 Yerel Ajan Ordusu (Donanım Profili, DAG Planlama & Canlı İcra)
python cli.py --army-hardware
python cli.py --army-plan "Sistemi analiz et, web araştırması yap ve özet rapor üret"
python cli.py --army "Bilgisayar donanımını ve kod tabanını denetleyip rapor üret"

# 4. Açık Veri Korpusu (1,651 Kayıt), Benchmark & CLI
python scripts/fetch_open_datasets.py --verify --benchmark
python cli.py --corpus-stats
python cli.py --corpus-search "Karl Friston active inference"

# 5. Tam Test Doğrulaması
python -m unittest discover -s tests -v
```

### KAM v5.0 — Yerel Ajan Ordusu (Manus-Sınıfı Çoklu Ajan İşletim Sistemi)
KAM v5.0, yerel donanım zarfına göre otomatik ölçeklenen **6 uzman ajanlı bir ordu** ve tam bilgisayar kontrol katmanı ekler:
- **6 Uzman Birlik (`python/kam/agent_army.py`):** `Başbuğ` (Planlayıcı/Komutan), `Gözcü` (Web/Playwright), `Demirci` (Kod/CodeAct), `Operatör` (Masaüstü/UIA/OS), `Bilge` (Analiz/Rapor) ve `Denetçi` (Doğrulama/Öz-Onarım).
- **Donanım-Duyarlı VRAM Zamanlayıcı (`ModelSlotManager`):** RTX 5060 (8 GB VRAM) + 64 GB RAM profilinde 7B–8B ağır modelleri `heavy=1` kuyruğuyla korur, 1.5B nano modelleri `nano=2` paralel çalıştırır ve 85°C üzeri termal baskıda otomatik nano modellere iner.
- **Tam Bilgisayar Kontrolü (`python/kam/computer_control.py`):** Thread-safe Playwright tarayıcı kontrolcüsü (Chrome/Edge otomatik algılama), Windows UI Automation (`UIAutomationClient`) semantik tıklama/yazma, `PIL.ImageGrab` hızlı canlı ekran yakalama ve CBF kalkanlı arka plan süreç yöneticisi.
- **REST & SSE API:** `/api/army/hardware`, `/api/army/plan`, `/api/army/run`, `/api/army/runs`, `/api/army/runs/<id>/stream`, `/api/army/runs/<id>/control`, `/api/army/runs/<id>/steer`, `/api/computer/screenshot`, `/api/computer/uia`, `/api/computer/browser`, `/api/computer/processes`.

### Derin Dokümantasyon
- [Mimari Spesifikasyon](docs/ARCHITECTURE.md)
- [Felsefe: Kut, Dirlik, Basiret ve Serbest Enerji](docs/PHILOSOPHY.md)
- [JSON-RPC 2.0 MCP Sunucu Protokolü](docs/MCP_SPEC.md)
- [Yol Haritası](docs/ROADMAP.md)

---

<p align="center">
  <img src="assets/kam_logo.png" alt="KAM" width="48" style="border-radius: 12px;" /><br/>
  <strong>Baş Mimar:</strong> <a href="https://github.com/bahattinyunus">Bahattin Yunus ÇETİN (@bahattinyunus)</a> &middot; <a href="LICENSE">Apache 2.0</a>
</p>

---

<!-- ARAT-DYNAMICS-BRAND -->
<div align="center">
<img src="./assets/arat-dynamics-footer.svg" width="100%" alt="kam — Arat Dynamics" />
<br/>
<sub><a href="https://github.com/ARAT-DYNAMICS"><strong>Arat Dynamics</strong></a> · <a href="https://github.com/bahattinyunus"><strong>Bahattin Yunus ÇETİN</strong></a> · Building What Comes Next · <a href="#readme">↑ Başa Dön</a></sub>
</div>
<!-- /ARAT-DYNAMICS-BRAND -->

---

<p align="center">
  <em>“İnsan bu dünyaya ilim ve dua vasıtasıyla tekemmül etmek için gelmiştir.”</em><br>
  <sub>— Bediüzzaman Said Nursî</sub>
</p>
