---
name: android
description: >-
  Production Android (Kotlin + Gradle) engineering workflow. Use whenever
  creating, modifying, refactoring, or debugging Android Activities, Fragments,
  ViewModels, Repositories, Room/DataStore persistence, Coroutines/Flow,
  Hilt/Koin DI, Gradle build files, ProGuard/R8 rules, or Android unit/lint
  checks—even if the user only mentions a screen, crash, or Gradle task.
---

# Android (Kotlin + Gradle) Engineering Skill

Enforces lifecycle-safe Kotlin/Android architecture, deterministic Gradle verification, and Zero-Trust hygiene without bloating `AGENTS.md`.

## Non-Negotiable Architecture Rules

- **Unidirectional Data Flow (UDF) & Layer Boundaries:** UI layer observes immutable `StateFlow<UiState>` from `ViewModel`; `ViewModel` never holds `Activity`, `Fragment`, `View`, or `Context` references (use `Application` or injected abstractions only when strictly required).
- **Structured Concurrency:** Never use `GlobalScope` or `runBlocking` on the main thread. Inject `CoroutineDispatcher`s (avoid hardcoded `Dispatchers.IO` inside testable classes) and cancel work with `viewModelScope` or `repeatOnLifecycle(Lifecycle.State.STARTED)`.
- **No Blocking Main Thread / Network on Main:** All disk I/O, Room queries, JSON parsing of large payloads, and network calls run off `Dispatchers.Main`.
- **Modular File Size & Static Gates:** Keep Kotlin files focused (prefer `<= 350` lines; split feature screens, state holders, mappers, and repositories). Enforce limits via Detekt/ktlint or Gradle `check` rather than prose alone.
- **Android Security Hygiene:** Never commit `local.properties`, `*.keystore`, `*.jks`, `google-services.json` secrets, or hardcoded API keys; never disable cleartext/TLS verification (`android:usesCleartextTraffic="true"` in release) or export components (`android:exported="true"`) without explicit intent-filter justification.

## Execution Workflow

1. **Map Gradle & Module Structure First:** Read `settings.gradle.kts`, root `build.gradle.kts`, and `gradle/libs.versions.toml` before touching dependencies or Kotlin code. Respect existing version catalogs (`libs.*`) and DI framework (Hilt/Koin/manual).
2. **Plan Minimal, Layer-Clean Changes:** Keep data models (`data/`), business logic (`domain/` or `ViewModel`), and UI (`ui/`) cleanly separated. Preserve existing package naming and null-safety contracts.
3. **Implement with Lifecycle & Error Safety:** Handle loading/error/empty states explicitly in `UiState`; catch specific exceptions (never swallow `CancellationException` inside `catch (e: Exception)`—always rethrow `CancellationException`).
4. **Verify Deterministically via Gradle:** Run the project's actual Gradle tasks and confirm `exit_code == 0`:
   - Compile & unit tests: `./gradlew testDebugUnitTest` (Windows: `.\gradlew.bat testDebugUnitTest`)
   - Static checks (when configured): `./gradlew lintDebug` and/or `./gradlew detekt ktlintCheck`
5. **Confirm Zero Regressions:** Report exact Gradle command, exit code, and passing test count before handing off to `@verifier`.

## Error Recovery

| Failure / Symptom | Concrete Recovery Action |
|---|---|
| `CancellationException` swallowed causing zombie coroutines or hanging tests | Catch specific exceptions or add `if (e is CancellationException) throw e` before generic fallback handling, then re-run `testDebugUnitTest`. |
| `Main dispatcher` failure in JVM unit tests (`Module with the Main dispatcher had failed to initialize`) | Add a JUnit rule calling `Dispatchers.setMain(StandardTestDispatcher())` / `resetMain()` and inject test dispatchers; verify with `./gradlew testDebugUnitTest`. |
| Gradle dependency or version catalog mismatch | Check `gradle/libs.versions.toml` and module `build.gradle.kts`, align versions strictly with the catalog, and verify via `./gradlew :app:dependencies` + compile task. |
| `lintDebug` fails on exported component, missing permission, or NewApi | Fix the manifest `android:exported`, add `@RequiresApi` / `Build.VERSION.SDK_INT` guard, and re-run `./gradlew lintDebug` until `exit_code == 0`. |
| Build fails due to missing Android SDK / `ANDROID_HOME` in sandbox | Record `INCONCLUSIVE` with exact missing SDK component in `.agent-state/PROGRESS.md` and escalate; never fabricate a passing build claim. |
