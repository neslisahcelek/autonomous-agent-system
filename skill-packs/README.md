# Optional Tech-Stack Skill Packs (`skill-packs/`)

Bu klasör, çekirdek `plugins/autonomous-core/` eklentisinden **bilinçli olarak ayrı tutulan**, isteğe bağlı (*opt-in*) teknoloji skill paketlerini barındırır.

## Neden `autonomous-core` İçinde Değil?

Resmi Agent Skills (`agentskills.io`) ve Claude Code / GitHub Copilot standartlarına göre etkinleştirilen her skill başlangıç bağlamında yer kaplar (katalog bütçesi ~%1). İlgisiz teknoloji skill'lerini her projeye varsayılan olarak yüklemek otomatik tetikleme (*auto-triggering*) kalitesini düşürür.

Bu yüzden 3 katmanlı yapı kullanılır:
1. **Çekirdek (`plugins/autonomous-core/skills/`):** Her projede geçerli 5 temel disiplin skill'i.
2. **Teknoloji Paketleri (`skill-packs/<stack>/`):** Yalnızca ilgili projede `--stack <name>` ile seçilerek kopyalanır.
3. **Proje İçi Skill'ler (`<hedef-proje>/.agents/skills/`):** Şirkete/projeye özel domain kuralları, API sözleşmeleri ve `@skill-curator` + `scripts/promote_skill.py` ile onaylanan yerel skill'ler.

## Mevcut Paketler

| Paket (`--stack`) | Kapsam |
|---|---|
| `android` | Kotlin + Android (Gradle, ViewModel/Lifecycle, Coroutines, Room/DI, ProGuard/R8, unit/instrumented test ve lint kapıları) |
| `compose` | Jetpack Compose UI (UDF/state hoisting, recomposition kararlılığı, `LaunchedEffect`/`remember`, erişilebilirlik, Compose UI testleri) |

## Kullanım

Tek komutla hem Antigravity hem GitHub Copilot uyumlu kurulum:

```powershell
python -I -B -X utf8 scripts/bootstrap_project.py --target <HEDEF_PROJE> --stack android --stack compose
```
