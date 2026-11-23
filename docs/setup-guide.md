# Kurulum ve Devreye Alma Kılavuzu (`autonomous-core`)

Bu kılavuz, güvenlik denetiminden geçmiş ve sıfır harici bağımlılığa sahip **`autonomous-core`** paketini bir sonraki adımda **herhangi bir projenize** (Antigravity, Claude Code, Cursor veya Codex ortamlarında) güvenli şekilde nasıl entegre edeceğinizi adım adım açıklar.

---

## 1. Ön Koşullar ve Hızlı Sağlık Kontrolü

- **Python 3.11+** (`python --version` — yalnızca standart kütüphane kullanılır; `pip install` veya `npm install` gerekmez).
- **Git** (kontrol noktası ve `HEAD` tabanlı kanıt doğrulaması için önerilir).
- **Kurulum öncesi bu depodaki güvenlik testlerini çalıştırın:**
  ```powershell
  cd c:\Users\Nesli\Documents\GitHub\autonomous-agent-system
  python -m unittest discover -s tests -v
  ```
  Tüm testler `OK` döndürmeden hiçbir hedef projede etkinleştirmeyin.

---

## 2. Antigravity Kurulumu (İki Seçenek)

### Seçenek A — Proje Bazlı Bağlama (Önerilen — Takım ve Git Uyumlu)

Hedef projenizin kök dizininde (ör. `C:\Projeler\ornek-uygulama`) aşağıdaki dosyaları oluşturun:

1. `templates/project-bootstrap/.agents/plugins.json` şablonunu hedef projenizin `.agents/plugins.json` yoluna kopyalayın ve `path` değerini bu deponun `plugins/` klasörüne işaret edecek şekilde güncelleyin:
   ```json
   {
     "entries": [
       {
         "path": "C:/Users/Nesli/Documents/GitHub/autonomous-agent-system/plugins",
         "include_only": ["autonomous-core"]
       }
     ]
   }
   ```
   *(Linux/macOS için mutlak yol örneği: `"/home/kullanici/autonomous-agent-system/plugins"` veya `"~/autonomous-agent-system/plugins"`.)*
2. Kalıcı görev durumu ve güvenlik günlüğü için hedef projeye `.agent-state/` şablonlarını kopyalayın:
   - `templates/project-bootstrap/.agent-state/task_state.template.json` -> `.agent-state/task_state.json`
   - `templates/project-bootstrap/.agent-state/PROGRESS.template.md` -> `.agent-state/PROGRESS.md`
   - `templates/project-bootstrap/.agent-state/HANDOFF.template.md` -> `.agent-state/HANDOFF.md`
   - `templates/project-bootstrap/.agent-state/DECISIONS.template.md` -> `.agent-state/DECISIONS.md`
3. Hedef projenin `.gitignore` dosyasına geçici denetim/devre kesici dosyalarını ekleyin (gizli veri sızıntısı ve git gürültüsünü önlemek için):
   ```gitignore
   .autonomous-state/
   ```
4. Antigravity oturumunu hedef projede yeniden başlattığınızda:
   - `plugins/autonomous-core/rules/AGENTS.md` otomatik yüklenir,
   - 5 modüler skill progressive disclosure ile keşfedilir,
   - `PreToolUse (*)`, `PostToolUse (*)`, `PreInvocation` ve `Stop` kancaları `python -I -B -X utf8` izolasyonuyla otomatik devreye girer.

### Seçenek B — Tüm Projeler İçin Global Aktivasyon (Makine Geneli)

Tüm projelerinizde her seferinde `.agents/plugins.json` eklemeden otomatik etkinleşmesini isterseniz `~/.gemini/config/plugins.json` dosyasına aynı `entries` kaydını ekleyebilirsiniz:

```json
{
  "entries": [
    {
      "path": "C:/Users/Nesli/Documents/GitHub/autonomous-agent-system/plugins",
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

- **`allowedCommandPrefixes`:** Hedef projenizin güvenli yerel doğrulama komutlarını (ör. `cargo test`, `go test`, `dotnet test`, `mvn test` — **paket kurmayan ve dış ağa çıkmayan** yerel komutlar) yalnızca inceledikten sonra ekleyin.
- **`circuitBreaker`:**
  - `maxInvocationsPerTurn`: Varsayılan `35` (uzun otonom sprint'lerde bilinçli olarak artırılabilir, asla sınırsız yapılmamalıdır).
  - `maxConsecutiveErrors`: Varsayılan `5` (aynı normalize hata 3 tekrarda kesilir).
  - `maxCallsPerMinute`: Varsayılan `40` (hız/maliyet yanığını önlemek için).
  - `maxWallClockSeconds`: Varsayılan `1800` (30 dk).
- **Değiştirilemeyen Öz-Koruma:** `policy.json`, `hooks.json`, `hooks/*.py`, `rules/AGENTS.md`, `skills/**`, `.agents/**`, `.git/hooks/**`, `.git/config` ve `.autonomous-state/**` üzerindeki yazma engeli `pre_tool_guard.py` içinde kod sabiti olarak kilitlidir — ajan bu korumayı kendi başına gevşetemez.

### Hızlı CLI Duman Testi (Smoke Test)

Kurulumdan sonra `pre_tool_guard.py` kancasının gerçek Antigravity stdin sözleşmesiyle `deny` döndürdüğünü doğrulayın:

```powershell
'{"hookEventName":"PreToolUse","cwd":"c:/Users/Nesli/Documents/GitHub/autonomous-agent-system","workspacePaths":["c:/Users/Nesli/Documents/GitHub/autonomous-agent-system"],"toolCall":{"id":"smoke-1","name":"run_command","args":{"CommandLine":"git push --force origin main"}}}' | python -I -B -X utf8 plugins/autonomous-core/hooks/pre_tool_guard.py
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
