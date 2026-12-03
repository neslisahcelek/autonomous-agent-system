# Autonomous Agent System — Zero-Trust, Project-Agnostic Multi-Agent Blueprint & Resource Pack

Herhangi bir yazılım projesine minimum yapılandırmayla takılabilen, **Zero-Trust güvenlik ilkesiyle** sertleştirilmiş, **projeden bağımsız (project-agnostic)** otonom multi-agent araştırma raporu ve kuruluma hazır kaynak paketi.

> **Güvenlik Önceliği #1:** Bu depodaki tüm kancalar (hooks), kurallar ve beceriler (skills) **sıfır harici bağımlılık** (yalnızca Python 3.11 standart kütüphanesi) ile yazılmış, 6 kriterli bağımsız Zero-Trust güvenlik denetiminden ve 10 maddelik Windows + Python 3.11 red-team testinden geçirilmiştir. Denetimden geçemeyen 22 araç/pratik repoya kesinlikle alınmamış ve gerekçeleriyle belgelenmiştir.

---

## Depo Yapısı

```text
autonomous-agent-system/
├── README.md                                  # Genel bakış ve hızlı başlangıç
├── docs/
│   ├── research-report.md                     # Kapsamlı Türkçe araştırma raporu (mimari, 20 canlı topluluk vakası, güvenlik matrisi, reddedilenler)
│   ├── security-audit-ledger.md               # 46 adayın 6 kriterli Zero-Trust denetim tablosu + 22 karantina/ret kaydı + 10 red-team kuralı
│   ├── setup-guide.md                         # Antigravity, Claude Code, Cursor, Codex ve WSL2/DevContainer kurulum kılavuzu
│   └── system-architecture-presentation.html  # Etkileşimli mimari sunum (sıfır dış bağımlılık, çevrimdışı tek dosya HTML)
├── plugins/
│   └── autonomous-core/                       # Antigravity-native, projeden bağımsız çekirdek eklenti
│       ├── plugin.json                        # Eklenti manifesti
│       ├── hooks.json                         # PreToolUse (*), PostToolUse (*), PreInvocation, Stop kancaları (python -I -B -X utf8)
│       ├── agents/                            # Native roller (@planner, @implementer, @verifier, @skill-curator)
│       ├── rules/
│       │   └── AGENTS.md                      # Özlü Zero-Trust otonom çalışma anayasası (<120 satır, <24 KB)
│       ├── hooks/
│       │   ├── policy.json                    # Özelleştirilebilir allow / force_ask / deny ve devre kesici limitleri
│       │   ├── common.py                      # Paylaşımlı yardımcılar (salt Python stdlib, atomik dosya kilidi, redaction)
│       │   ├── pre_tool_guard.py              # Fail-closed Zero-Trust kapısı (NTFS junction/ADS/UNC, obfuscation, self-mod, Unicode)
│       │   ├── post_tool_audit.py             # Ham veri saklamayan, secret maskelemeli JSONL denetim + kanıt/idempotency günlüğü
│       │   └── loop_circuit_breaker.py        # 6 boyutlu döngü/maliyet devre kesicisi ve güvenli Stop kancası
│       └── skills/                            # Agent Skills (SKILL.md) açık standardına uygun 5 modüler beceri (EN)
│           ├── autonomous-task-loop/          # Plan -> Execute -> Verify -> Compact -> Handoff döngüsü
│           ├── multi-agent-handoff/           # Güvenilmez veri zarflı (<UNTRUSTED_SUBAGENT_DATA>) deterministik görev devri
│           ├── self-verification-gate/        # Kanıt-temelli doğrulama (PASS / FAIL / INCONCLUSIVE)
│           ├── security-review-gate/          # Bağımlılık/skill/MCP öncesi Zero-Trust tarama + Unicode denetçi scripti
│           └── context-compaction-state/      # Context rot önleme ve dosya tabanlı kalıcı durum yönetimi
├── skill-packs/                               # İsteğe bağlı (opt-in) teknoloji skill paketleri (android, compose)
│   ├── README.md                              # 3 katmanlı skill mimarisi (core vs skill-packs vs proje içi)
│   ├── android/                               # Kotlin + Android (Gradle, Lifecycle, Coroutines, güvenlik, test)
│   └── compose/                               # Jetpack Compose (UDF, recomposition, side-effect, UI test)
├── scripts/
│   ├── bootstrap_project.py                   # Sıfır bağımlılıklı tek-komut kurulum (--runtime antigravity|copilot|both + --stack)
│   ├── mine_skill_candidates.py               # audit.jsonl & papercuts.jsonl'dan tekrar eden hataları yakalayan aday madencisi (+ SKIP)
│   └── promote_skill.py                       # @skill-curator taslaklarını lint + güvenlik taramasından geçirip terfi ettiren araç
├── templates/
│   ├── project-bootstrap/                     # Hedef projeye kopyalanabilir .agents/ ve .agent-state/ başlangıç şablonları
│   ├── universal/                             # Claude Code, Cursor, Codex ve güvenli MCP adaptör şablonları
│   └── sandbox/                               # İsteğe bağlı DevContainer ve Windows + WSL2 sertleştirme şablonları
├── tools/
│   └── mission-control/                       # Sıfır bağımlılıklı yerel Canlı Ajan Takip Paneli (127.0.0.1) + opsiyonel studio_addon.py
└── tests/                                     # Otomatik güvenlik, kaçış simülasyonu, devre kesici ve depo bütünlük testleri
    ├── test_pre_tool_guard.py
    ├── test_loop_circuit_breaker.py
    ├── test_mission_control.py
    └── test_repo_integrity.py
```

---

## Temel Mimari İlkeler

```mermaid
flowchart TB
    subgraph Flow["1. Gorev Akisi (Sirali Roller)"]
        direction LR
        User["Kullanici / Hedef"] --> Planner["@planner (Task'lari .agent-state/task_state.json'a yazar)"]
        Planner --> Impl["@implementer (Tek Yazar, kodlar & test eder)"]
        Impl --> Verifier["@verifier (Bagimsiz dogrular)"]
        Verifier -->|"Kod/Test Hatasi (Orchestrator -> Duzeltme)"| Impl
        Verifier -->|"Plan/Mimari Hatasi (Orchestrator -> Re-plan)"| Planner
        Verifier -->|"Kanitli PASS (exit 0)"| Done["Temiz Git Commit & Teslim"]
    end

    subgraph Hooks["2. Her Tool Cagrisinda Calisan Kontrol Katmani (*)"]
        direction LR
        Guard["PreToolUse Guard (pre_tool_guard.py - Fail-Closed)"] -->|"ALLOW"| Tool["Tool Calisir (Dosya / Komut / Test)"]
        Guard -->|"FORCE_ASK"| Approval["Insan Onayi (HITL)"]
        Guard -->|"DENY"| Block["Sert Engel + Log"]
        Tool --> Audit["PostToolUse Audit (Redaction + treeFingerprint)"]
        Audit --> Breaker["Circuit Breaker (PreInvocation / Stop)"]
        Breaker -->|"Limit / Hata / INCONCLUSIVE"| Escalate["Insana Eskalasyon"]
    end

    Flow -->|"Tum rollerin her dosya / komut cagrisi (*)"| Guard
```

1. **Önce Deterministik Kontrol Düzlemi, Sonra LLM:** İzin sınırları, yıkıcı komut engelleme, gizli anahtar koruması, döngü limitleri ve doğrulama kararları prompt tavsiyesine değil, `python -I -B -X utf8` ile izole çalışan fail-closed hook'lara emanet edilir.
2. **Kancalar Korkuluk, Sandbox Duvardır:** Hook'lar semantik politika ve maliyet kapısı sağlar; güvenilmez kod veya tam gözetimsiz çalıştırma için OS/container/WSL2 izolasyonu şarttır ([setup-guide.md](docs/setup-guide.md)).
3. **Tek Yazar + İzole Salt-Okunur Alt-Ajanlar:** Araştırma ve doğrulama paralel salt-okunur alt-ajanlarla yapılır; kod/dosya yazma tek akışta (veya ayrık Git worktree'lerde) yürütülür. Alt-ajan çıktıları her zaman güvenilmez veri (`<UNTRUSTED_SUBAGENT_DATA>`) olarak işlenir.
4. **Taze Bağlam (Fresh Context) + Dosya Tabanlı Durum:** Uzun sohbetlerde oluşan context rot'u önlemek için makine-okunur durum `.agent-state/task_state.json` dosyasında, kararlar ve devir notları Markdown dosyalarında tutulur.

---

## Hızlı Doğrulama ve Başlangıç

1. **Otomatik Güvenlik ve Bütünlük Testlerini Çalıştırın (sıfır dış bağımlılık, Python 3.11+):**
   ```powershell
   python -I -B -X utf8 -m unittest discover -s tests -v
   ```
2. **Raporu, Denetim Defterini ve Etkileşimli Sunumu İnceleyin:**
   - Etkileşimli mimari sunum (tarayıcıda doğrudan açılır): [docs/system-architecture-presentation.html](docs/system-architecture-presentation.html)
   - Detaylı bulgular ve topluluk vakaları: [docs/research-report.md](docs/research-report.md)
   - 46 adayın denetim tablosu ve reddedilen 22 bileşen: [docs/security-audit-ledger.md](docs/security-audit-ledger.md)
3. **Sıfırdan Yeni Proje Yaratın veya Mevcut Projeye Kurun (`--init` + `--runtime`):**
   - **Sıfırdan yeni proje yaratma** (klasörü açar, `.gitignore` ekler, `git init` + `develop` dalına geçer ve harness'ı kurar):
     ```powershell
     python -I -B -X utf8 scripts/bootstrap_project.py --target <YENI_PROJE_YOLU> --init --runtime antigravity
     ```
   - **Sadece GitHub Copilot / CLI projesi için** (yalnızca `.github/` + `AGENTS.md` + `.agent-state/` üretir):
     ```powershell
     python -I -B -X utf8 scripts/bootstrap_project.py --target <HEDEF_PROJE_YOLU> --runtime copilot --stack android --stack compose
     ```
   - **Sadece Antigravity projesi için** (yalnızca `.agents/` + `AGENTS.md` + `.agent-state/` üretir):
     ```powershell
     python -I -B -X utf8 scripts/bootstrap_project.py --target <HEDEF_PROJE_YOLU> --runtime antigravity --stack android --stack compose
     ```
   - **Her iki ortamı birden destekleyen ekip reposu için** (`--runtime both`, varsayılan):
     ```powershell
     python -I -B -X utf8 scripts/bootstrap_project.py --target <HEDEF_PROJE_YOLU> --stack android --stack compose
     ```
   - Mevcut teknoloji paketlerini listelemek için `--list-stacks` kullanılabilir.
   - **Tekrar eden hatalardan otomatik skill adayı çıkarma ve insan onaylı terfi:**
     ```powershell
     python -I -B -X utf8 scripts/mine_skill_candidates.py --target <HEDEF_PROJE>
     python -I -B -X utf8 scripts/promote_skill.py --draft <HEDEF_PROJE>\.agent-state\skill-drafts\<ad> --target <HEDEF_PROJE>
     ```
     *(Gereksiz bir adayı kalıcı olarak yoksaymak için `--skip <candidate_id>` kullanılır.)*
   - Adım adım Antigravity, Claude Code, Cursor, Codex ve WSL2/DevContainer kurulum talimatları: [docs/setup-guide.md](docs/setup-guide.md)
