# Autonomous Mission Control — Canlı Ajan Takip Paneli

Herhangi bir projenizde çalışan ajanların **aktif hedefini, görev ilerlemesini, alınan kararları (`DECISIONS.md`), ilerleme/devir notlarını (`PROGRESS.md`, `HANDOFF.md`), 6 boyutlu devre kesici sayaçlarını ve secret maskelemeli canlı aksiyon günlüğünü (`audit.jsonl`)** tek ekranda izlemenizi sağlayan, **sıfır harici bağımlılıklı, yalnızca `127.0.0.1` yerel portta salt-okunur çalışan** web arayüzü.

## Başlatma

İzlemek istediğiniz projenin klasör yolunu `--project` parametresiyle verin:

```powershell
python -I -B -X utf8 tools/mission-control/server.py --project C:\Projeler\yeni-proje --port 8765
```

Ardından tarayıcınızda şu adresi açın:
- `http://127.0.0.1:8765/`

## Güvenlik Tasarımı

- **Yalnızca `127.0.0.1` (Loopback):** Ağ dışına (`0.0.0.0`) asla açılmaz; `Host` başlığı ve `Sec-Fetch-Site` Fetch Metadata kontrolleriyle DNS rebinding ve cross-site okumaları engeller.
- **Salt-Okunur (Read-Only):** Yalnızca `GET`/`HEAD` isteklerine yanıt verir (`POST`/`PUT`/`DELETE` -> `405 Method Not Allowed`); hiçbir proje dosyasını değiştirmez.
- **Sıfır DOM-XSS & Katı CSP:** Arayüz `innerHTML` kullanmaz; yalnızca `document.createElement` ve `textContent` ile çalışır. Sunucu `require-trusted-types-for 'script'`, `img-src 'none'`, `frame-ancestors 'none'` ve `X-Frame-Options: DENY` başlıklarını zorlar.
- **Çift Katmanlı Secret Maskeleme:** Sunucu yalnızca `.agent-state/` ve `.autonomous-state/` dosyalarını okur ve yanıta vermeden önce tüm metinleri `common.redact_secrets()` süzgecinden geçirir.
