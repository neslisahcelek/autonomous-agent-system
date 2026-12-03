---
name: compose
description: >-
  Production Jetpack Compose UI engineering workflow. Use whenever building,
  refactoring, theming, animating, or debugging `@Composable` screens,
  components, state hoisting, recomposition performance, `LaunchedEffect` /
  `SideEffect`, Material 3 themes, Navigation Compose, Previews, or Compose UI
  tests—even if the user only mentions UI layout, laggy scrolling, or a screen.
---

# Jetpack Compose Engineering Skill

Enforces unidirectional state hoisting, recomposition stability, safe side effects, accessibility, and deterministic Compose UI verification.

## Non-Negotiable Compose Rules

- **Strict State Hoisting & Stateless Leaves:** Separate stateful route composables (`XxxRoute(viewModel = ...)` that collect `collectAsStateWithLifecycle()`) from pure stateless screen composables (`XxxScreen(uiState, onAction)`). Never pass a `ViewModel` into reusable child components.
- **Modifier Discipline:** Every public reusable composable accepts `modifier: Modifier = Modifier` as its **first optional parameter** and applies it once to its root layout node—never reuse the same `modifier` on multiple children.
- **Recomposition Stability:** Avoid unstable mutable collections (`MutableList`, `HashMap`) in composable parameters; prefer immutable data classes, `@Immutable` / `@Stable` wrappers, and stable `key = { it.id }` + `contentType` on every `LazyColumn` / `LazyRow` `items(...)` call.
- **Safe Side Effects Only:** Never trigger network calls, navigation, or `ViewModel` mutations directly inside composition body. Use `LaunchedEffect(key)` for suspend work tied to keys, `DisposableEffect` for listeners with `onDispose`, and `rememberUpdatedState` when callbacks change across recompositions.
- **Accessibility & Material 3 Tokens:** Never hardcode raw hex colors or `sp`/`dp` magic numbers when `MaterialTheme.colorScheme` / `typography` tokens exist. Provide meaningful `contentDescription` (or `null` for decorative icons) and minimum `48.dp` touch targets.

## Execution Workflow

1. **Inspect Existing Theme & Design System:** Read the project's `Theme.kt`, `Color.kt`, `Type.kt`, and shared component library before writing new composables. Reuse existing tokens and spacing conventions.
2. **Design Route vs Stateless Screen Split:** Define an immutable `UiState` + sealed `UiEvent` / callback lambdas so the stateless composable can be previewed and tested without a `ViewModel` or DI graph.
3. **Implement Clean, Small Composables:** Break complex screens into focused private sub-composables (`<= 60` lines per composable, `<= 350` lines per file). Add `@Preview` functions for light/dark or empty/error states.
4. **Verify Deterministically:** Run Gradle compilation, unit tests, and Compose UI tests (or Robolectric/screenshot tests if configured) and confirm `exit_code == 0`:
   - Compile & unit/Robolectric tests: `./gradlew testDebugUnitTest` (Windows: `.\gradlew.bat testDebugUnitTest`)
   - Compose UI tests (when emulator/device available): `./gradlew connectedDebugAndroidTest`
   - Static checks: `./gradlew lintDebug`
5. **Audit Recomposition & Accessibility Before Handoff:** Confirm `Lazy*` lists have stable `key`, no state writes occur in composition, and test tags (`Modifier.testTag(...)`) match UI test assertions.

## Error Recovery

| Failure / Symptom | Concrete Recovery Action |
|---|---|
| Infinite recomposition loop or flickering UI | Inspect composition body for direct state writes or unstable lambda/list allocations; move side effects into `LaunchedEffect` / `derivedStateOf` and re-run Compose tests. |
| `LazyColumn` scroll jank or lost item state | Add stable `key = { item.id }` and `contentType` to `items(...)`, switch `remember` to `rememberSaveable` where needed, and verify with UI test / benchmark. |
| One-shot event (snackbar / navigation) fires twice after rotation | Model one-shot events as state with explicit consumption callback (`onMessageShown()`) or `Channel` collected inside `repeatOnLifecycle(STARTED)`, then verify with config-change test. |
| Compose UI test fails with `SemanticsNode not found` | Add explicit `Modifier.testTag(...)` or semantic `contentDescription`, use `composeTestRule.waitUntil` for async state, and re-run the test target. |
| No emulator/device available for `connectedDebugAndroidTest` | Run JVM/Robolectric Compose tests if configured; otherwise mark instrumented verification `INCONCLUSIVE` in `.agent-state/PROGRESS.md` and report exact blocker. |
