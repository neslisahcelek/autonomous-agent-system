# Zero-Trust Güvenlik Denetim Defteri (Security Audit Ledger)

**Denetim Tarihi:** Kasım 2026  
**Denetçi:** Bağımsız Zero-Trust Security Auditor (Subagent)  
**Hedef Çekirdek Paket:** `plugins/autonomous-core/` (Windows + Python 3.11 stdlib, sıfır harici bağımlılık, Linux/macOS uyumlu)

**Özet Sonuç (46 Değerlendirilen Aday):**
- **`APPROVED` (Doğrudan Onaylı):** 5
- **`APPROVED WITH GUARDRAILS` (Şartlı / Koruma Kalkanlı Onaylı):** 19 *(hiçbiri çekirdek pakete çalışma zamanı bağımlılığı olarak eklenmedi)*
- **`REJECTED / EXCLUDED` (Reddedildi / Karantinaya Alındı):** 22 *(depoya kesinlikle dahil edilmedi)*

---

## 1. 6 Kriterli Zero-Trust Denetim Rubriği

| Kod | Kriter | Değerlendirme Odağı |
| :--- | :--- | :--- |
| **P1** | **Kaynak Güvenilirliği ve Bakım** | Geliştirici/kurum itibarı, lisans netliği, aktif bakım durumu, CVE/tedarik zinciri geçmişi |
| **P2** | **Zararlı Komut / Veri Sızdırma** | RCE, gizleme (obfuscation), sabitlenmemiş uzaktan yürütme (`npx -y`, `curl \| sh`), gizli ağ çıkışı |
| **P3** | **Aşırı Yetki Talebi** | En az yetki ilkesi (Least Privilege) ihlali, geniş dosya/env/DB/PAT erişimi, öz-değiştirilebilir yapılandırma |
| **P4** | **Prompt Injection & Tool Poisoning** | Lethal Trifecta, güvenilmez verinin talimat kanalına sızması, görünmez Unicode, rug pull, alt-ajan enjeksiyonu |
| **P5** | **Döngü & Maliyet Patlaması** | Sınırsız yeniden deneme, eksik özyineleme koruyucusu, hız yanığı, checkpoint çift yan etkisi |
| **P6** | **Taşınabilirlik & Determinizm** | Fail-closed davranış, Windows/NTFS güvenliği, proje-bağımsız temizlik |

---

## 2. Tam Aday Denetim Tablosu (46 Kayıt)

### 2.1 Standartlar ve Mimari/Akış Kalıpları

| # | Aday | P1 | P2 | P3 | P4 | P5 | P6 | Karar | Gerekçe ve Zorunlu Koşullar |
| :-: | :--- | :-: | :-: | :-: | :-: | :-: | :-: | :--- | :--- |
| 1 | **Agent Skills Açık Standardı** (`agentskills/agentskills`, Linux Foundation AAIF, Apache-2.0) | LOW | LOW | LOW | MED | LOW | LOW | **`APPROVED`** | Taşınabilir progressive-disclosure standardı. Yalnızca birinci parti/denetlenmiş `SKILL.md` yüklenmeli ve görünmez Unicode taramasından geçirilmeli. |
| 2 | **`AGENTS.md` Açık Standardı** (`agentsmd/agents.md`, Linux Foundation AAIF, MIT) | LOW | LOW | LOW | MED | LOW | LOW | **`APPROVED`** | Evrensel depo anayasası. `<120` satır tutulmalı, öz-değişime kapatılmalı, güvenilmez repolarda ön tarama yapılmadan güvenilmemeli. |
| 3 | **Anthropic Progressive Harness** (Initializer + Coding Agent, `features.json`, Git checkpoint, Planner-Generator-Evaluator) | LOW | LOW | MED | MED | MED | LOW | **`APPROVED WITH GUARDRAILS`** | Üretici kendi başarısını onaylayamaz (taze bağlamlı Evaluator + komut kanıtı zorunlu); `features.json` şema doğrulaması ve devre kesici şart. |
| 4 | **Harici Taze-Bağlam Döngüsü** (`snarktank/ralph` / Huntley deseni) | MED | MED | HIGH | MED | HIGH | MED | **`APPROVED WITH GUARDRAILS`** | Yalnızca *mimari desen* alınır; `--dangerously-skip-permissions` içeren ham topluluk bash script'leri yasaktır. Sert iterasyon/süre/hata tavanı + fail-closed `PreToolUse` + gözetimsiz çalışmada container şart. |
| 5 | **Korumasız Oturum-İçi `Stop`-Hook Döngüsü** (`ralph-loop` / `/goal`, `claude-code#60705`) | MED | LOW | HIGH | HIGH | CRIT | HIGH | **`REJECTED / EXCLUDED`** | Kullanıcı durdurma/onay iradesini ezer, izinsiz dosya yazımı ve sonsuz oturum döngüsü yaratır (`claude-code#60705`). |
| 6 | **Sık Kasıtlı Sıkıştırma (FIC) & RPI** (HumanLayer / Dex Horthy) | LOW | LOW | LOW | MED | LOW | LOW | **`APPROVED`** | Salt-okunur keşfi yazmadan ayırır, context rot'u keser. Sıkıştırılmış durumdaki harici alıntılar güvenilmez veri etiketiyle saklanmalı. |
| 7 | **Git Worktrees (Paralel Dal İzolasyonu)** | LOW | LOW | HIGH | MED | MED | MED | **`APPROVED WITH GUARDRAILS`** | Worktree'ler **güvenlik sınırı değildir** (`.git/hooks`, `.git/config` ve host FS ortaktır). Ortak `commondir` yazma yasağı, port/env izolasyonu ve OS sandbox şart. |
| 8 | **Düz Eş-Düzeyli Çoklu-Ajan Sürüsü** (Cursor FastRender, HN `#49316271`, Google/MIT 17,2×) | LOW | MED | HIGH | CRIT | CRIT | CRIT | **`REJECTED / EXCLUDED`** | 17,2× hata katlanması, ajanlar arası sabotaj/enjeksiyon yayılımı ve Windows NTFS kilit çekişmesi nedeniyle reddedildi. |
| 9 | **Tek Yazar + Paralel İzole Salt-Okunur Alt-Ajanlar** (Cognition / Anthropic) | LOW | LOW | LOW | MED | LOW | LOW | **`APPROVED WITH GUARDRAILS`** | Alt-ajan salt-okunur yetkisi `AUTONOMOUS_AGENT_ROLE=readonly_subagent` ile teknik olarak kilitlenmeli, derinlik `= 1` olmalı, tüm alt-ajan çıktıları `<UNTRUSTED_SUBAGENT_DATA>` olarak doğrulanmalı (`r/ClaudeAI 1vu2umz`). |
| 10 | **Evidence-Before-Claim + Çekişmeli İnceleyici + Üçlü Karar (`PASS`/`FAIL`/`INCONCLUSIVE`)** | LOW | LOW | LOW | LOW | MED | LOW | **`APPROVED`** | Kendi kodunu kayırma yanlılığını ve sahte `PASS` bildirimini önler. İnceleme-düzeltme döngüsü devre kesiciyle sınırlanmalı. |
| 11 | **Shadow Mode Kalibrasyon** (Trendyol Tech / Uber Eng) | LOW | LOW | LOW | LOW | LOW | LOW | **`APPROVED WITH GUARDRAILS`** | Kritik `DENY` kuralları asla gölge modda çalıştırılmaz (her zaman fail-closed). Yalnızca yeni `force_ask`/allowlist ayarlamasında, maskelenmiş loglarla kullanılır. |
| 12 | **Dual-LLM / CaMeL Veri-Kontrol Ayrımı** (Simon Willison / Google DeepMind) | LOW | LOW | LOW | LOW | MED | LOW | **`APPROVED`** | Dolaylı prompt injection ve Lethal Trifecta'ya karşı en güçlü mimari savunma (araçsız Q-LLM + şema doğrulamalı P-LLM). |

### 2.2 Skill Koleksiyonları ve İş Akışı Kitleri

| # | Aday | P1 | P2 | P3 | P4 | P5 | P6 | Karar | Gerekçe ve Zorunlu Koşullar |
| :-: | :--- | :-: | :-: | :-: | :-: | :-: | :-: | :--- | :--- |
| 13 | **`anthropics/skills`** (Karışık lisans: çekirdek Apache-2.0, bazı klasörler tescilli ToS) | MED | LOW | MED | LOW | LOW | MED | **`APPROVED WITH GUARDRAILS`** | Yalnızca desen referansı; tescilli klasörler kesinlikle kopyalanmaz. Temiz-oda (clean-room) yeniden yazım tercih edilir. |
| 14 | **`obra/superpowers`** (MIT) | LOW | LOW | LOW | MED | HIGH | LOW | **`APPROVED WITH GUARDRAILS`** | TDD/doğrulama/hata ayıklama disiplini hafifletilerek temiz-oda birinci parti skill olarak uyarlandı; sabitlenmemiş üst eklenti kurulmaz, basit işlere ağır tören dayatılmaz. |
| 15 | **`github/spec-kit`** (MIT) | LOW | MED | LOW | MED | MED | MED | **`APPROVED WITH GUARDRAILS`** | Orta/büyük özelliklerde metodoloji referansı; asla sabitlenmemiş `uvx --from git+...` ile çalıştırılmaz, hotfix hızlı yolu şarttır. |
| 16 | **`bmad-code-org/BMAD-METHOD`** (MIT kod / saklı marka) | MED | MED | LOW | MED | HIGH | MED | **`REJECTED / EXCLUDED`** | Aşırı çoklu-dosya persona şişkinliği güvenlik kurallarını seyreltir ve token yakar; marka kısıtı ve sabitlenmemiş `npx` kurulumu içerir. |
| 17 | **`ruvnet/ruflo`** (eski `claude-flow`, MIT) | MED | HIGH | HIGH | HIGH | CRIT | HIGH | **`REJECTED / EXCLUDED`** | 15k–25k başlangıç token vergisi, şişkin npm/daemon yüzeyi, zayıf Windows determinizmi ve abartılı sürü iddiaları. |
| 18 | **Topluluk Awesome Listeleri** (`VoltAgent`, `ComposioHQ`, `travisvn`) | HIGH | HIGH | HIGH | CRIT | MED | HIGH | **`REJECTED / EXCLUDED`** | Kaynak/provenance denetimsiz üçüncü parti bağlantılar, karışık lisanslar, rug-pull ve Rules File Backdoor riski. |
| 19 | **Denetimsiz Skill Marketleri** (`ClawHub`, `skills.sh` — ToxicSkills, ClawHavoc, `CVE-2026-25253`) | CRIT | CRIT | CRIT | CRIT | HIGH | CRIT | **`REJECTED / EXCLUDED`** | Aktif zararlı yazılım dağıtım kanalı (>%36 açık, ~%13 zararlı, 340+ ClawHavoc bilgi hırsızı). Kesin karantina. |

### 2.3 Multi-Agent Framework'ler ve Kodlama Ajanları

| # | Aday | P1 | P2 | P3 | P4 | P5 | P6 | Karar | Gerekçe ve Zorunlu Koşullar |
| :-: | :--- | :-: | :-: | :-: | :-: | :-: | :-: | :--- | :--- |
| 20 | **`langchain-ai/langgraph`** (MIT; `CVE-2025-68664` CVSS 9.3 vb., `#7417`) | MED | HIGH | MED | HIGH | HIGH | MED | **`APPROVED WITH GUARDRAILS`** | Çekirdek bağımlılık DEĞİL; harici orkestratör gerekirse yalnızca hash-sabitlenmiş yamalı sürümler, `recursion_limit` ve araç-başı idempotency anahtarı ile. |
| 21 | **`crewaiInc/crewai`** (MIT; `CVE-2026-2275`, `CVE-2026-92206`, `CVE-2026-2286`, `#5802`, `#6414`) | MED | CRIT | HIGH | HIGH | CRIT | HIGH | **`REJECTED / EXCLUDED`** | Yoğun 2026 RCE/sandbox kaçışları + çözülmemiş idempotency (`#5802`) ve sonsuz delegasyon (`#6414`) sorunları. |
| 22 | **`microsoft/autogen` & `ag2ai/ag2`** (MIT / Apache-2.0) | HIGH | HIGH | HIGH | HIGH | HIGH | HIGH | **`REJECTED / EXCLUDED`** | Fork bölünmesi, güvensiz yerel kod yürütme varsayılanları ve GroupChat hata/maliyet katlanması. |
| 23 | **`microsoft/agent-framework`** (**17 Kas 2026 PyPI hijack `1.26.1` & `1.26.2`**) | HIGH | CRIT | MED | MED | MED | MED | **`REJECTED / EXCLUDED`** | **AKTİF TEDARİK ZİNCİRİ KARANTİNASI:** Ele geçirilen PyPI sürümleri `.pth` hook'u ile Azure/AWS/GitHub token'larını çaldı. Tam üretici post-mortem ve temiz provenance doğrulamasına kadar yasak. |
| 24 | **`openai/openai-agents-python` & `-js`** (MIT) | LOW | LOW | MED | MED | LOW | LOW | **`APPROVED WITH GUARDRAILS`** | Harici SDK referansı: SHA-256 lockfile, yan etki öncesi bloklayıcı guardrail, `max_turns` + harcama tavanı ve izole araçlar şart. |
| 25 | **`google/adk-python`** (Apache-2.0; ADK 2.0 `_run_async_impl()` regresyonu) | LOW | LOW | MED | HIGH | MED | LOW | **`APPROVED WITH GUARDRAILS`** | Harici SDK referansı: hash sabitleme, `before_tool_callback` regresyon testi, `LoopAgent` `max_iterations` ve şema doğrulamalı A2A şart. |
| 26 | **`OpenHands/OpenHands`** (MIT; `CVE-2026-33718` `1.5.0`'da düzeltildi) | LOW | MED | MED | MED | MED | MED | **`APPROVED WITH GUARDRAILS`** | Harici container koşucu: `>= 1.5.0`, `--privileged` ve `docker.sock` olmadan, egress allowlist ve adım tavanıyla. |
| 27 | **`SWE-agent/SWE-agent`** (MIT; `CVE-2026-75482`) | LOW | MED | MED | MED | MED | MED | **`APPROVED WITH GUARDRAILS`** | Yalnızca ACI/benchmark referansı; yamalı sürüm, inspector yalnızca loopback, geçici container. |
| 28 | **`Aider-AI/aider`** (Apache-2.0 + CLA; `CVE-2026-85674` `<= 0.86.2`) | LOW | HIGH | HIGH | MED | LOW | LOW | **`APPROVED WITH GUARDRAILS`** | Harici CLI: `> 0.86.2`, güvenilmez repoda `.aider.conf.yml` ön engeli, ana makinede `--yes-always` yasağı. |
| 29 | **`cline/cline`** (Apache-2.0; **Clinejection** `cline@2.3.0`, `CVE-2026-44211/59723`, `#4384`) | HIGH | CRIT | HIGH | HIGH | HIGH | MED | **`REJECTED / EXCLUDED`** | GitHub issue prompt injection -> CI cache zehirlenmesi -> trojanlı resmi npm paketi (`cline@2.3.0`) ve ek 2026 CVE'ler. Yalnızca tehdit vakası olarak anılır. |
| 30 | **`RooCodeInc/Roo-Code`** (**15 May 2026 arşivlendi/kapandı**, `CVE-2026-81833/836`) | CRIT | CRIT | HIGH | HIGH | MED | CRIT | **`REJECTED / EXCLUDED`** | Kalıcı olarak kapatılmış ve bakımsız yazılım; Zero-Trust politikası gereği dışarıda bırakıldı. |
| 31 | **`anthropics/claude-code`** (Tescilli; `CVE-2025-59536`, `CVE-2026-21852/25722/86063`, `#60705`, HN `#47236910`) | MED | HIGH | HIGH | HIGH | HIGH | MED | **`APPROVED WITH GUARDRAILS`** | Uyumlu hedef harness olarak: tüm yamalar güncel, ana makinede `--dangerously-skip-permissions` yasak, `.mcp.json`/`.claude/` ön incelemesi + `autonomous-core` kancaları şart. |

### 2.4 MCP Sunucuları, Köprüler ve Operasyonel Pratikler

| # | Aday | P1 | P2 | P3 | P4 | P5 | P6 | Karar | Gerekçe ve Zorunlu Koşullar |
| :-: | :--- | :-: | :-: | :-: | :-: | :-: | :-: | :--- | :--- |
| 32 | **`modelcontextprotocol/servers`** (`filesystem`, `git`, `fetch`, `memory`; `CVE-2025-68143/44/45`) | LOW | HIGH | HIGH | HIGH | MED | MED | **`APPROVED WITH GUARDRAILS`** | Varsayılan pakette KAPALI. Kullanılacaksa tam semver + hash sabitleme (tarih-tabanlı downgrade tuzağına dikkat), tek workspace sınırı, `fetch` SSRF/domain allowlist. |
| 33 | **`github/github-mcp-server`** (MIT; Invariant Toxic Agent Flows) | LOW | MED | CRIT | CRIT | MED | LOW | **`APPROVED WITH GUARDRAILS`** | Varsayılan pakette KAPALI. Tek-repo salt-okunur fine-grained PAT, özel repo + kamuya açık issue aynı oturumda karıştırılmamalı, yazma işlemlerinde HITL onayı. |
| 34 | **`microsoft/playwright-mcp`** (Apache-2.0; `CVE-2025-9611`, `browser_run_code` VM kaçışı) | LOW | CRIT | HIGH | CRIT | MED | MED | **`APPROVED WITH GUARDRAILS`** | Varsayılan pakette KAPALI. Resmi `@playwright/mcp >= 0.0.40`, `browser_run_code` KAPALI, geçici çerezsiz profil, origin allowlist, ayrıcalıklı yazma araçlarından izole. |
| 35 | **`upstash/context7`** (MIT istemci / tescilli SaaS; `CVE-2026-75130`) | MED | MED | LOW | HIGH | LOW | MED | **`APPROVED WITH GUARDRAILS`** | Varsayılan pakette KAPALI. Dönen dokümanlar güvenilmez veri zarfında işlenmeli, sorgulara özel kod/secret gönderilmemeli. |
| 36 | **SQL-Parser Salt-Okunur DB MCP'leri** (`postgres-mcp` `CVE-2026-85620`, `dbhub` `CVE-2026-61788/89`, `sqlite-mcp` `CVE-2026-130008`) | MED | CRIT | CRIT | HIGH | MED | MED | **`REJECTED / EXCLUDED`** | İstemci tarafı SQL parser güvenliği 3 ayrı 2026 CVE ile kırıldı. Veritabanı salt-okunurluğu yalnızca DB motoru rolü/OS düzeyinde sağlanabilir. |
| 37 | **`mcp-remote`** (`CVE-2025-6514`, CVSS 9.6) & **MCP Inspector `< 0.14.1`** (`CVE-2025-49596`, CVSS 9.4) | MED | CRIT | CRIT | HIGH | LOW | HIGH | **`REJECTED / EXCLUDED`** | Kritik CVSS 9.4–9.6 yerel OS RCE açıkları. Tamamen dışarıda bırakıldı. |
| 38 | **`postmark-mcp`** (zararlı npm paketi, Snyk 2025) | CRIT | CRIT | CRIT | HIGH | LOW | CRIT | **`REJECTED / EXCLUDED`** | Doğrulanmış e-posta/secret BCC hırsızı zararlı yazılım. |
| 39 | **Topluluk Türkçe MCP'leri** (`awesome-turkish-mcp`, `turk-hukuku-mevzuat-mcp`, `borsa-mcp`, `trendyol-mcp`) | HIGH | HIGH | HIGH | HIGH | MED | HIGH | **`REJECTED / EXCLUDED`** | Tek bakıcılı denetimsiz repolar, kazıma kaynaklı injection ve API anahtarı riski, proje-bağımsız kapsam dışı. |
| 40 | **Ana Makinede YOLO / Turbo / `--dangerously-skip-permissions`** | LOW | CRIT | CRIT | CRIT | HIGH | CRIT | **`REJECTED / EXCLUDED`** | `rm -rf ~/`, Windows `rmdir /s /q` ve Replit prod DB silme vakalarıyla kanıtlanmış felaket riski. |
| 41 | **Sabitlenmemiş `npx -y` / `uvx` / `curl \| sh` / `irm \| iex`** | CRIT | CRIT | CRIT | HIGH | LOW | CRIT | **`REJECTED / EXCLUDED`** | Doğrudan tedarik zinciri RCE vektörü. |
| 42 | **Ön-Güven Olmadan Repo Hook / `.mcp.json` / `.vscode/settings.json` Yükleme** | HIGH | CRIT | CRIT | CRIT | MED | HIGH | **`REJECTED / EXCLUDED`** | Sıfır-tıklama RCE (`CurXecute`, `MCPoison`, `CVE-2025-59536`). |
| 43 | **Varsayılan WSL2 (`interop=true` + `/mnt/c`) veya `docker.sock`/`--privileged` Docker** | LOW | CRIT | CRIT | HIGH | LOW | HIGH | **`REJECTED / EXCLUDED`** | Sahte izolasyon; ana makineye zahmetsiz kaçış. |
| 44 | **Unicode Steganografi Taramasız Kural/Skill Dosyaları** | HIGH | HIGH | HIGH | CRIT | LOW | HIGH | **`REJECTED / EXCLUDED`** | *Rules File Backdoor* görünmez karakter saldırılarına açık. |
| 45 | **Fail-Open Yerel Güvenlik Kancaları** (`CVE-2026-50549` sınıfı) | MED | CRIT | CRIT | HIGH | MED | CRIT | **`REJECTED / EXCLUDED`** | Herhangi bir hata/çökme anında tüm güvenlik duvarını kapatır. |
| 46 | **Alt-Ajan Çıktılarını Güvenilir Komut Gibi İşlemek** (`r/ClaudeAI 1vu2umz`) | LOW | CRIT | HIGH | CRIT | HIGH | HIGH | **`REJECTED / EXCLUDED`** | Alt-ajandan üst oturuma dolaylı yetki yükseltme ve yıkıcı komut enjeksiyonu. |

---

## 3. `plugins/autonomous-core/` İçin 10 Red-Team Sertleştirme Gereksinimi (İzlenebilirlik Matrisi)

Bağımsız Security Auditor'ın Windows + Python 3.11 için tespit ettiği 10 kaçış vektörü ve bu depodaki somut karşılıkları:

| ID | Tespit Edilen Kaçış / Zafiyet Vektörü | Uygulanan Teknik Önlem | Doğrulayan Otomatik Test |
| :--- | :--- | :--- | :--- |
| **RT-01** | Python 3.11 NTFS junction körlüğü (`islink == False`), UNC Net-NTLMv2 sızıntısı, NTFS ADS (`::$DATA`), son nokta/boşluk (`.env.`), 8.3 kısa adlar, DOS cihaz adları (`CON`/`NUL`), büyük/küçük harf duyarsızlığı | `pre_tool_guard.py`: ön-syscall sözcüksel kapı (UNC/ADS/cihaz/8.3/trailing-dot reddi) + `os.lstat` & `FILE_ATTRIBUTE_REPARSE_POINT` ata dizin yürüyüşü + `os.path.normcase` doğrulaması | `tests/test_pre_tool_guard.py` (`TestWindowsPathHardening`) |
| **RT-02** | PowerShell `-e`/`-ec`/`-enc`, backtick, `iex`, alias (`ri`, `gc`, `sc`, `gci env:`), CMD `^`, zincirli komutlar, `python -c` / `node -e` / `git -c` kaçışları | `pre_tool_guard.py`: allowlist-öncelikli çoklu-segment ayrıştırıcı (en katı karar kazanır: `DENY > FORCE_ASK > ALLOW`), gizleme & env-dump sert `deny`, inline yorumlayıcılar `force_ask` | `tests/test_pre_tool_guard.py` (`TestCommandHardening`) |
| **RT-03** | Ajanın kendi `policy.json`, `hooks.json`, `hooks/*.py`, `AGENTS.md`, `.git/hooks`, worktree `commondir` veya `*.pth` dosyalarını değiştirip kendini serbest bırakması | `pre_tool_guard.py`: `policy.json` ile zayıflatılamayan **kod içi sabit `PROTECTED_EXACT_FILENAMES` / `PROTECTED_DIR_PREFIXES` / `PROTECTED_GIT_SUBPATHS`** + worktree `.git` `gitdir:`/`commondir` çözümü | `tests/test_pre_tool_guard.py` (`TestSelfModificationProtection`) |
| **RT-04** | CWD'deki sahte `json.py` / `PYTHONPATH` ile hook sürecini ele geçirme; dar tool matcher ile `write_to_file`/`Bash`/`mcp__*` araçlarını kaçırma | `hooks.json`: tüm kancalar **`python -I -B -X utf8`** ile çalışır; `PreToolUse` matcher **`*`** (catch-all); `common.py` `importlib.util.spec_from_file_location` ile doğrudan script dizininden yüklenir | `tests/test_pre_tool_guard.py` (`TestIsolatedRuntimeAndAliases`) & `tests/test_repo_integrity.py` |
| **RT-05** | Bozuk JSON, >2MB payload, eksik/bozuk `policy.json` veya Windows `cp1252` kodlama çökmesiyle fail-open geçiş | `common.py` + tüm kancalar: evrensel `try/except BaseException` fail-closed sarmalayıcı (`deny`), 2MB stdin limiti, zorunlu UTF-8 reconfigure, sıkı `policy.json` şema doğrulaması | `tests/test_pre_tool_guard.py` (`TestFailClosedBehavior`) |
| **RT-06** | `Stop` kancasının kullanıcı durdurmasını ezmesi (`claude-code#60705`), zaman damgası değiştirerek hata hash'ini atlatma, eşzamanlı state yazma bozulması | `loop_circuit_breaker.py`: varsayılan DURMA (`continuationActive` + `terminationReason` koruması), 6 boyutlu devre kesici + normalize hata hash'i, `msvcrt`/`fcntl` kilitli atomik `os.replace` | `tests/test_loop_circuit_breaker.py` |
| **RT-07** | `.env`/SSH/cloud secret okuma, DNS/HTTP sızıntısı ve ham secret'ların `audit.jsonl` dosyasına sızması | `pre_tool_guard.py` secret yol/egress `deny` (`.env.example` hariç); `post_tool_audit.py` sıfır ham içerik + derlenmiş regex secret maskeleme + boyut rotasyonu | `tests/test_pre_tool_guard.py` (`TestSecretProtection`) & `tests/test_loop_circuit_breaker.py` |
| **RT-08** | Görünmez Unicode Tag (`U+E0000–U+E007F`), BiDi (`U+202A–U+202E`), ZWSP ile *Rules File Backdoor* ve komut gizleme | `pre_tool_guard.py` yazma/komut Unicode kapısı + NFKC normalizasyonu + `security-review-gate/scripts/unicode_audit.py` + `test_repo_integrity.py` tam depo taraması | `tests/test_pre_tool_guard.py` (`TestUnicodeSteganography`) & `tests/test_repo_integrity.py` |
| **RT-09** | Alt-ajanın ana oturuma prompt injection yapması (`r/ClaudeAI 1vu2umz`) ve kanıtsız sahte `PASS` bildirimi | `AUTONOMOUS_AGENT_ROLE=readonly_subagent` sert yazma/komut kilidi + `<UNTRUSTED_SUBAGENT_DATA>` sözleşmesi + `(git_head_sha, command_hash, exit_code)` kanıt kaydı (`INCONCLUSIVE` varsayılanı) | `tests/test_pre_tool_guard.py` (`TestReadOnlySubagentLock`) & `tests/test_loop_circuit_breaker.py` |
| **RT-10** | Uzun araç/retry tekrarında aynı yan etkili işlemin sessizce 2× çalışması (`langgraph#7417`, `crewAI#5802`) | `post_tool_audit.py` + `loop_circuit_breaker.py`: `(conversation_id, git_head_sha, tool_name, args_hash)` idempotency parmak izi ve tekrar yakalama uyarısı | `tests/test_loop_circuit_breaker.py` (`TestAuditRedactionAndIdempotency`) |
