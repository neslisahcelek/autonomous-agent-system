# Autonomous Mission Control — Canlı Ajan Takip Paneli (v2)

Projelerinizde çalışan ajanları ve alt-ajanları **proje bazlı sekmelerle** ayrı ayrı takip etmenizi ve gerektiğinde tek tıkla **Acil Durdurma (Kill-Switch)** uygulamanızı sağlayan, sıfır harici bağımlılıklı yerel kontrol paneli.

## Özellikler

- **Proje Sekmeleri (`--project` ve `--projects-config`):** Birden fazla projeyi tek ekranda sekme olarak gösterir. `--projects-config <dosya.json>` ile sunucuyu yeniden başlatmadan dinamik sıcak-yenileme (hot-reload) yapılabilir (`projects.example.json` şablonunu inceleyin).
- **Ajan Bazlı İzleme:** `loop_state.json` içindeki `agents` haritası sayesinde ana ajanı ve paralel alt-ajanları (`primary` / `readonly_subagent`) ayrı satırlarda gösterir; tek tıkla logları ajana göre süzer.
- **Staging Medya Önizleme (`--enable-staging-media`, isteğe bağlı):** Seçili projenin `staging/pending_review/` altındaki MP4 ve önizleme karelerini HTTP `Range` (`206 Partial Content`) desteğiyle mobilden güvenli ve salt-okunur izletir (varsayılan kapalı, `img-src 'none'` / `media-src 'none'`).
- **Acil Durdurma / Devam Et (`--enable-control`):** Onay penceresi (`<dialog>`) üzerinden `.autonomous-state/emergency_stop.flag` yazar. Ajanın bir sonraki araç (`PreToolUse`) ve model (`PreInvocation`) çağrısı anında durdurulur; ajan bu bayrağı silemez.
- **Opsiyonel Video Studio Eklentisi (`--enable-studio`, varsayılan kapalı):** Proje-özel video üretim/staging onay uç noktalarını (`studio_addon.py`) yalnızca açıkça istendiğinde yükler; `--enable-control` ile birbirinden ayrıştırılmıştır.

## Başlatma

### Salt-Okunur Mod (Varsayılan)
```powershell
python -I -B -X utf8 tools/mission-control/server.py --project <TARGET_PROJECT_PATH> --port 8765
```

### Dinamik Proje Listesi + Staging Önizleme + Acil Durdurma + Tailscale Serve (Mobilden Takip)
```powershell
python -I -B -X utf8 tools/mission-control/server.py `
  --projects-config tools/mission-control/projects.local.json `
  --port 8765 `
  --allowed-host <YOUR_TAILNET_HOST>.ts.net `
  --enable-control `
  --enable-staging-media
```

Ardından Tailscale dahili HTTPS vekilini açın (`tailscale funnel` **kesinlikle** kullanmayın):
```powershell
tailscale serve --bg 8765
```

## Güvenlik Tasarımı

- **Yalnızca `127.0.0.1` (Loopback):** Ağ dışına (`0.0.0.0`) asla açılmaz; `Host` başlığı ve `Sec-Fetch-Site` Fetch Metadata kontrolleriyle DNS rebinding ve cross-site saldırılarını engeller.
- **Kontrol Koruması:** `--enable-control` verilmediğinde tüm `POST`/`PUT`/`DELETE` istekleri `405` alır. Açıkken ise `Sec-Fetch-Site: same-origin`, `Content-Type: application/json`, `X-Mission-Control-Action: 1` özel başlığı ve `<dialog>` onay penceresi zorunludur.
- **Sıfır DOM-XSS & Katı CSP:** Arayüz yalnızca `document.createElement` + `textContent` kullanır; `require-trusted-types-for 'script'`, `img-src 'none'` / `media-src 'none'` (yalnızca `--enable-staging-media` verildiğinde `'self'`), `frame-ancestors 'none'` ve `X-Frame-Options: DENY` zorlanır.
