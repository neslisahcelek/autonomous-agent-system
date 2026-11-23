# Autonomous Mission Control — Canlı Ajan Takip Paneli

Herhangi bir projenizde çalışan ajanların **aktif hedefini, görev ilerlemesini, alınan kararları (`DECISIONS.md`), ilerleme/devir notlarını (`PROGRESS.md`, `HANDOFF.md`), 6 boyutlu devre kesici sayaçlarını ve secret maskelemeli canlı aksiyon günlüğünü (`audit.jsonl`)** tek ekranda izlemenizi sağlayan, **sıfır harici bağımlılıklı, yalnızca `127.0.0.1` yerel portta salt-okunur çalışan** web arayüzü.

## Başlatma

İzlemek istediğiniz projenin klasör yolunu `--project` parametresiyle verin:

```powershell
python -I -B -X utf8 tools/mission-control/server.py --project C:\Projeler\yeni-proje --port 8765
```

Ardından tarayıcınızda şu adresi açın:
- `http://127.0.0.1:8765/`

## Dışarıdan Mobilden Güvenli Erişim (Tailscale Serve)

Panel **hiçbir zaman** `0.0.0.0` veya modem port yönlendirmesi ile internete açılmamalıdır. Gün içinde dışarıdan mobilden izlemek için **Tailscale** özel mesh ağı kullanın:

1. Hem Windows bilgisayarınıza hem telefonunuza Tailscale kurup aynı hesapla oturum açın (`winget install Tailscale.Tailscale`).
2. Bilgisayarınızın Tailscale MagicDNS adını öğrenin:
   ```powershell
   tailscale status --json | Select-String "DNSName"
   ```
   (Örneğin: `nesli-pc.tail12345.ts.net`)
3. Paneli yerel loopback üzerinde çalıştırırken yalnızca bu Tailscale alan adını `--allowed-host` ile izinli kılın:
   ```powershell
   python -I -B -X utf8 tools/mission-control/server.py --project C:\Projeler\yeni-proje --port 8765 --allowed-host nesli-pc.tail12345.ts.net
   ```
4. Ayrı bir terminalde Tailscale dahili HTTPS vekilini başlatın (yalnızca kendi tailnet cihazlarınıza açıktır, public internete kapalıdır — `tailscale funnel` **kesinlikle** kullanmayın):
   ```powershell
   tailscale serve --bg 8765
   ```
5. Telefonunuzda Tailscale VPN açıkken tarayıcıdan `https://nesli-pc.tail12345.ts.net/` adresini açın.

## Güvenlik Tasarımı

- **Yalnızca `127.0.0.1` (Loopback):** Ağ dışına (`0.0.0.0`) asla açılmaz; `Host` başlığı ve `Sec-Fetch-Site` Fetch Metadata kontrolleriyle DNS rebinding ve cross-site okumaları engeller.
- **Salt-Okunur (Read-Only):** Yalnızca `GET`/`HEAD` isteklerine yanıt verir (`POST`/`PUT`/`DELETE` -> `405 Method Not Allowed`); hiçbir proje dosyasını değiştirmez.
- **Sıfır DOM-XSS & Katı CSP:** Arayüz `innerHTML` kullanmaz; yalnızca `document.createElement` ve `textContent` ile çalışır. Sunucu `require-trusted-types-for 'script'`, `img-src 'none'`, `frame-ancestors 'none'` ve `X-Frame-Options: DENY` başlıklarını zorlar.
- **Çift Katmanlı Secret Maskeleme:** Sunucu yalnızca `.agent-state/` ve `.autonomous-state/` dosyalarını okur ve yanıta vermeden önce tüm metinleri `common.redact_secrets()` süzgecinden geçirir.
