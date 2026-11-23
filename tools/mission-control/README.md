# Autonomous Mission Control — Canlı Ajan Takip Paneli (v2)

Projelerinizde çalışan ajanları ve alt-ajanları **proje bazlı sekmelerle** ayrı ayrı takip etmenizi ve gerektiğinde tek tıkla **Acil Durdurma (Kill-Switch)** uygulamanızı sağlayan, sıfır harici bağımlılıklı yerel kontrol paneli.

## Özellikler

- **Proje Sekmeleri (`--project` tekrarlanabilir):** Birden fazla projeyi tek ekranda sekme olarak gösterir (`?project=<id>` yalnızca başlangıçta izinli projelere bağlanır).
- **Ajan Bazlı İzleme:** `loop_state.json` içindeki `agents` haritası sayesinde ana ajanı ve paralel alt-ajanları (`primary` / `readonly_subagent`) ayrı satırlarda gösterir; tek tıkla logları ajana göre süzer.
- **Acil Durdurma / Devam Et (`--enable-control`):** Onay penceresi (`<dialog>`) üzerinden `.autonomous-state/emergency_stop.flag` yazar. Ajanın bir sonraki araç (`PreToolUse`) ve model (`PreInvocation`) çağrısı anında durdurulur; ajan bu bayrağı silemez.

## Başlatma

### Salt-Okunur Mod (Varsayılan)
```powershell
python -I -B -X utf8 tools/mission-control/server.py --project C:\Users\Nesli\Belgeler\clones\good4 --port 8765
```

### Çoklu Proje + Acil Durdurma Açık + Tailscale Serve (Mobilden Takip)
```powershell
python -I -B -X utf8 tools/mission-control/server.py `
  --project "Good4=C:\Users\Nesli\Belgeler\clones\good4" `
  --port 8765 `
  --allowed-host desktop-ou0jask.tailfa5ffc.ts.net `
  --enable-control
```

Ardından Tailscale dahili HTTPS vekilini açın (`tailscale funnel` **kesinlikle** kullanmayın):
```powershell
tailscale serve --bg 8765
```

## Güvenlik Tasarımı

- **Yalnızca `127.0.0.1` (Loopback):** Ağ dışına (`0.0.0.0`) asla açılmaz; `Host` başlığı ve `Sec-Fetch-Site` Fetch Metadata kontrolleriyle DNS rebinding ve cross-site saldırılarını engeller.
- **Kontrol Koruması:** `--enable-control` verilmediğinde tüm `POST`/`PUT`/`DELETE` istekleri `405` alır. Açıkken ise `Sec-Fetch-Site: same-origin`, `Content-Type: application/json`, `X-Mission-Control-Action: 1` özel başlığı ve `<dialog>` onay penceresi zorunludur.
- **Sıfır DOM-XSS & Katı CSP:** Arayüz yalnızca `document.createElement` + `textContent` kullanır; `require-trusted-types-for 'script'`, `img-src 'none'`, `frame-ancestors 'none'` ve `X-Frame-Options: DENY` zorlanır.
