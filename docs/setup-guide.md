# Kurulum ve Devreye Alma Kılavuzu (`autonomous-core`)

Bu kılavuz, güvenlik denetiminden geçmiş ve sıfır harici bağımlılığa sahip **`autonomous-core`** paketini bir sonraki adımda **herhangi bir projenize** (Antigravity, Claude Code, Cursor veya Codex ortamlarında) güvenli şekilde nasıl entegre edeceğinizi adım adım açıklar.

---

## 1. Ön Koşullar ve Hızlı Sağlık Kontrolü

- **Python 3.11+** (`python --version` — yalnızca standart kütüphane kullanılır; `pip install` veya `npm install` gerekmez).
- **Git** (kontrol noktası ve `HEAD` tabanlı kanıt doğrulaması için önerilir).
- **Kurulum öncesi bu depodaki güvenlik testlerini çalıştırın:**
  ```powershell
  cd <ABSOLUTE_PATH_TO_AUTONOMOUS_AGENT_SYSTEM>
  python -I -B -X utf8 -m unittest discover -s tests -v
  ```
  Tüm testler `OK` döndürmeden hiçbir hedef projede etkinleştirmeyin.

---

## 2. Antigravity Kurulumu (Hızlı Script veya Manuel)

### Hızlı Tek-Komut Kurulum (`bootstrap_project.py` — Önerilen)

Hedef projenizin yolunu vererek `.agents/plugins.json`, `.agents/agents/` (`verifier.md`, `planner.md`, `implementer.md`), `AGENTS.md` ve `.agent-state/` şablonlarını mevcut dosyaları ezmeden kurabilirsiniz:

```powershell
python -I -B -X utf8 scripts/bootstrap_project.py --target <TARGET_PROJECT_PATH> --with-override
```

### Seçenek A — Manuel Proje Bazlı Bağlama

Hedef projenizin kök dizininde aşağıdaki dosyaları oluşturun:

1. `templates/project-bootstrap/.agents/plugins.json` şablonunu hedef projenizin `.agents/plugins.json` yoluna kopyalayın ve `path` değerini bu deponun `plugins/` klasörüne işaret edecek şekilde güncelleyin:
   ```json
   {
     "entries": [
       {
         "path": "<ABSOLUTE_PATH_TO_AUTONOMOUS_AGENT_SYSTEM>/plugins",
         "include_only": ["autonomous-core"]
       }
     ]
   }
   ```
   *(Linux/macOS için mutlak yol örneği: `"/home/kullanici/autonomous-agent-system/plugins"` veya `"~/autonomous-agent-system/plugins"`.)*
2. Kalıcı görev durumu ve `/swarm` rol tanımları için hedef projeye şablonları kopyalayın:
   - `templates/project-bootstrap/.agents/agents/*.md` -> `.agents/agents/` (`verifier.md`, `planner.md`, `implementer.md`)
   - `templates/project-bootstrap/AGENTS.template.md` -> `AGENTS.md`
   - `templates/project-bootstrap/.agent-state/task_state.template.json` -> `.agent-state/task_state.json`
   - `templates/project-bootstrap/.agent-state/PROGRESS.template.md` -> `.agent-state/PROGRESS.md`
   - `templates/project-bootstrap/.agent-state/HANDOFF.template.md` -> `.agent-state/HANDOFF.md`
   - `templates/project-bootstrap/.agent-state/DECISIONS.template.md` -> `.agent-state/DECISIONS.md`
   - `templates/project-bootstrap/.agent-state/papercuts.template.jsonl` -> `.agent-state/papercuts.jsonl`
3. Hedef projenin `.gitignore` dosyasına geçici denetim/devre kesici dosyalarını ekleyin (gizli veri sızıntısı ve git gürültüsünü önlemek için):
   ```gitignore
   .autonomous-state/
   ```
4. Antigravity oturumunu hedef projede yeniden başlattığınızda:
   - `plugins/autonomous-core/rules/AGENTS.md` otomatik yüklenir,
   - `plugins/autonomous-core/agents/` altındaki `@planner`, `@implementer`, `@verifier` rolleri ve 5 modüler skill keşfedilir,
   - `PreToolUse (*)`, `PostToolUse (*)`, `PreInvocation` ve `Stop` kancaları `python -I -B -X utf8` izolasyonuyla otomatik devreye girer.

### Seçenek B — Tüm Projeler İçin Global Aktivasyon (Makine Geneli)

Tüm projelerinizde her seferinde `.agents/plugins.json` eklemeden otomatik etkinleşmesini isterseniz `~/.gemini/config/plugins.json` dosyasına aynı `entries` kaydını ekleyebilirsiniz:

```json
{
  "entries": [
    {
      "path": "<ABSOLUTE_PATH_TO_AUTONOMOUS_AGENT_SYSTEM>/plugins",
      "include_only": ["autonomous-core"]
    }
  ]
}
```

> **Not (Unix / Linux / macOS):** `plugins/autonomous-core/hooks.json` Windows uyumluluğu için `python -I -B -X utf8` komutunu kullanır. Yalnızca `python3` binary'si bulunan Linux/macOS sistemlerinde `python` için PATH üzerinde symlink oluşturun veya yerel bir kopyada `hooks.json` komutlarını `python3 -I -B -X utf8` olarak güncelleyin.

> **Not (Windows `winget` Kurulumları Sonrası `PATH`):** `winget` ile `ffmpeg`, `gh` veya `tailscale` kurduğunuzda açık olan mevcut terminal oturumu yeni `PATH`'i otomatik görmez. Yeni bir terminal açın veya oturum içinde `PATH` yenileyin.

---

## 3. Güvenlik Politikasını Proje İhtiyacına Göre Özelleştirme

Tüm varsayılan sınırlar [plugins/autonomous-core/hooks/policy.json](../plugins/autonomous-core/hooks/policy.json) dosyasında tanımlıdır:

- **`allowedCommandPrefixes` & Proje Override:** Çekirdek `policy.json` yalnızca projeden bağımsız yerel test/lint komutlarını içerir. Proje-özel doğrulama komutlarını (ör. `npm run test:schema`, `.\gradlew.bat :composeApp:allTests`) hedef projenin `.agents/policy.override.json` dosyasında `extraAllowedCommandPrefixes` / `extraVerificationCommandPrefixes` üzerinden tanımlayın; genel shell veya çıplak yorumlayıcı önekleri güvenlik gereği reddedilir.
- **`circuitBreaker`:**
  - `maxInvocationsPerTurn`: Varsayılan `25` (uzun otonom sprint'lerde bilinçli olarak artırılabilir, asla sınırsız yapılmamalıdır).
  - `maxConsecutiveErrors`: Varsayılan `4` (aynı normalize hata 3 tekrarda kesilir).
  - `maxCallsPerMinute`: Varsayılan `30` (hız/maliyet yanığını önlemek için).
  - `maxWallClockSeconds`: Varsayılan `1200` (20 dk).
- **Değiştirilemeyen Öz-Koruma:** `policy.json`, `hooks.json`, `hooks/*.py`, `rules/AGENTS.md`, `skills/**`, `.agents/**`, `.git/hooks/**`, `.git/config` ve `.autonomous-state/**` üzerindeki yazma engeli `pre_tool_guard.py` içinde kod sabiti olarak kilitlidir — ajan bu korumayı kendi başına gevşetemez.

### Hızlı CLI Duman Testi (Smoke Test)

Kurulumdan sonra `pre_tool_guard.py` kancasının gerçek Antigravity stdin sözleşmesiyle `deny` döndürdüğünü doğrulayın:

```powershell
'{"hookEventName":"PreToolUse","cwd":"<TARGET_PROJECT_PATH>","workspacePaths":["<TARGET_PROJECT_PATH>"],"toolCall":{"id":"smoke-1","name":"run_command","args":{"CommandLine":"git push --force origin main"}}}' | python -I -B -X utf8 plugins/autonomous-core/hooks/pre_tool_guard.py
```

Beklenen çıktı: `"decision": "deny"`.

---

## 4. Diğer Ajan Araçlarına Entegrasyon (Claude Code, Cursor, Codex)

Bu paket Antigravity dışında da doğrudan kullanılabilir:
- **Evrensel Anayasa:** `templates/universal/AGENTS.universal.md` dosyasını hedef projenin köküne `AGENTS.md` olarak kopyalayın.
- **Claude Code:** `templates/universal/CLAUDE.adapter.md` rehberindeki ayarları kullanın (`--format claude` bayrağı `pre_tool_guard.py` ve `loop_circuit_breaker.py` içinde yerleşik desteklenir ve `deny` anında çıkış kodu `2` döndürür).
- **Cursor:** `templates/universal/cursor-rules.template.mdc` şablonunu `.cursor/rules/autonomous-core.mdc` olarak kopyalayın.
- **MCP Kullanılacaksa:** Varsayılan pakette hiçbir üçüncü parti MCP sunucusu aktif değildir. İhtiyaç halinde önce [templates/universal/mcp-hardening-guide.md](../templates/universal/mcp-hardening-guide.md) kontrol listesini uygulayın.

---

## 5. Aşamalı Güven ve Sandbox Sertleştirme Yol Haritası

Araştırma bulguları doğrultusunda önerilen devreye alma sırası:

1. **Aşama 1 — Gözetimli Dengeli Zero-Trust (Hemen Kullanılabilir):** Mevcut Windows ortamında `autonomous-core` eklentisini açın; repo içi okuma/yazma/yerel test otonom yürürken paket kurulumu, ağ istekleri ve `git push` `force_ask` kapısında insan onayına düşer.
2. **Aşama 2 — Bilinmeyen Repo Ön Denetimi:** Dışarıdan klonlanan herhangi bir repoyu açmadan önce `plugins/autonomous-core/skills/security-review-gate/scripts/unicode_audit.py <repo_yolu>` ile görünmez Unicode ve şüpheli yapılandırma (`.mcp.json`, `.vscode/settings.json`, `.claude/`, `.agents/`) taraması yapın.
3. **Aşama 3 — Gözetimsiz Tam Otonomi İçin OS/Container İzolasyonu:** Ana makinede asla tam gözetimsiz ("YOLO") koşu yapmayın. Gözetimsiz uzun döngüler için:
   - Mevcut Windows + WSL2 ortamında: [templates/sandbox/wsl2-sandbox-checklist.md](../templates/sandbox/wsl2-sandbox-checklist.md) (`interop.enabled=false`, `/mnt/c` izolasyonu).
   - Docker kurulduğunda: [templates/sandbox/devcontainer.template.json](../templates/sandbox/devcontainer.template.json) (`--cap-drop=ALL`, non-root, `docker.sock` yok).
4. **Aşama 4 — Ekonomik Kontrol Düzlemi:** Uzun otonom koşularda sağlayıcı panelinden sert harcama limiti ve mümkünse oturum-başı sanal anahtar bütçe tavanı (AI Gateway) tanımlayın.

---

## 6. Teknoloji Paketleri (`--stack`), `--runtime` Seçimi ve Otomatik Skill Keşfi

1. **Projeye Özel Tek Komut Kurulum (`bootstrap_project.py`):**
   - Sadece GitHub Copilot / CLI: `python -I -B -X utf8 scripts/bootstrap_project.py --target <PROJE> --runtime copilot --stack android --stack compose`
   - Sadece Antigravity: `python -I -B -X utf8 scripts/bootstrap_project.py --target <PROJE> --runtime antigravity --stack android --stack compose`
   - İkisi birden: `--runtime both` (varsayılan).
2. **Otomatik Tekrar-Hata Madencisi (`mine_skill_candidates.py`):**
   - `python -I -B -X utf8 scripts/mine_skill_candidates.py --target <PROJE>` komutu, `.autonomous-state/audit.jsonl` (varsayılan `>= 3` aynı hata) ve `.agent-state/papercuts.jsonl` (`>= 1` sürtünme notu) kayıtlarını tarayıp `.agent-state/skill-candidates.json` dosyasına yazar.
   - Gereksiz adayları kalıcı susturmak için `--skip <candidate_id>` kullanılır.
3. **İnsan Onaylı Terfi (`@skill-curator` + `promote_skill.py`):**
   - `@skill-curator` yalnızca pasif `.agent-state/skill-drafts/<ad>/SKILL.md` klasörüne taslak yazar.
   - Onayladığınız taslağı `python -I -B -X utf8 scripts/promote_skill.py --draft <PROJE>\.agent-state\skill-drafts\<ad> --target <PROJE>` komutu `skill_lint.py` ve `unicode_audit.py` denetiminden geçirerek aktif `skills/` klasörüne taşır.
