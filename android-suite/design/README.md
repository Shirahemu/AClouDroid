# AClouDroid `:design` — Independent Material 3 UI Library

`android-suite/design` is a standalone Android library (`app.acloudroid.suite.design`) providing the shared Material 3 theme, accessibility primitives, and reusable Jetpack Compose components for the six independently installable AClouDroid suite applications: **Photos**, **Drive**, **Notes**, **Calendar**, **Contacts**, and **Reminders**.

This module is strictly a UI library:

- It is **not** the Photos app and does **not** implement or imply working iCloud authentication or synchronization.
- It declares **zero** Android permissions, **zero** exported components, and **zero** networking, analytics, remote-config, or proprietary SDK dependencies.
- It does not include a runnable demo APK that could misrepresent live iCloud access.

## Project Boundary & Toolchain

`android-suite/` is an isolated Gradle build that reuses the repository's root Gradle wrapper without duplicating wrapper binaries or modifying root `settings.gradle.kts`.

- **Gradle wrapper**: root `./gradlew` invoked with `-p android-suite` (Gradle `9.6.0`).
- **Required JDK**: JDK 25 for the Gradle daemon (matching root `gradle/gradle-daemon-jvm.properties`); Kotlin/Java bytecode target is Java 11.
- **Required Android SDK**: `platforms;android-37.0` (`compileSdk = 37`, `minSdk = 29`) and `build-tools;36.0.0` / `37.0.0`.
- **Repositories**: Google Maven (`google()`) and Maven Central (`mavenCentral()`) only, enforced via `RepositoriesMode.FAIL_ON_PROJECT_REPOS`.

### Build, Test & Lint Commands

Run from the repository root:

```sh
./gradlew -p android-suite --no-daemon :design:assembleDebug :design:assembleRelease
./gradlew -p android-suite --no-daemon :design:testDebugUnitTest
./gradlew -p android-suite --no-daemon :design:lintDebug
```

To compile (or run on a connected Android emulator/device) the Compose instrumentation tests:

```sh
./gradlew -p android-suite --no-daemon :design:assembleDebugAndroidTest
./gradlew -p android-suite --no-daemon :design:connectedDebugAndroidTest
```

A dedicated CI workflow (`.github/workflows/android-suite.yml`) runs these tasks with pinned JDK 25 / SDK `platforms;android-37.0` / Build Tools `36.0.0` & `37.0.0`, verifies that the merged release manifest and `design-release.aar` contain zero permissions and zero exported components, and clearly distinguishes instrumentation compilation (`assembleDebugAndroidTest`) from emulator execution (`connectedDebugAndroidTest`).

## Dependency Decisions

Versions in `android-suite/gradle/libs.versions.toml` are aligned with the root repository's verified toolchain:

| Dependency | Version | Rationale |
| --- | --- | --- |
| Android Gradle Plugin (`com.android.library`) | `9.4.1` | Matches root AGP; uses AGP 9 built-in Kotlin support without legacy `kotlin-android`. |
| Kotlin Compose Compiler (`org.jetbrains.kotlin.plugin.compose`) | `2.4.20` | Matches root Kotlin toolchain. |
| Jetpack Compose BOM (`androidx.compose:compose-bom`) | `2026.09.00` | Declared with `api(platform(...))`, `debugImplementation(platform(...))`, and `androidTestImplementation(platform(...))` so `foundation`, `ui`, `ui-graphics`, `material3`, `material-icons-core`, `material-icons-extended`, `ui-tooling`, `ui-test-manifest`, and `ui-test-junit4` all resolve consistently from Google Maven. |
| `androidx.activity:activity-compose` | `1.13.0` | Provides `enableEdgeToEdge` and `SystemBarStyle` for host-app system bar integration. |
| `androidx.lifecycle:lifecycle-runtime-ktx` | `2.11.0` | Explicit lifecycle/savedstate alignment with `activity-compose:1.13.0` and root toolchain. |
| `androidx.core:core-ktx` | `1.15.0` | Standard AndroidX core extensions. |
| `junit:junit` / `androidx.test.ext:junit` / `espresso-core` | `4.13.2` / `1.2.1` / `3.6.1` | Standard JVM and Android instrumentation test runners. |

No image loader (e.g. Coil), HTTP client, telemetry library, or network font provider is included. Host apps supply their own thumbnail renderer via the `SuiteMediaGrid` slot.

## Theme Policy

Entry point: `app.acloudroid.suite.design.theme.SuiteTheme`.

- **Brightness mode (`SuiteThemeMode`)**: defaults to `SuiteThemeMode.System` (follows Android system dark mode), with explicit `Light` and `Dark` overrides.
- **Dynamic color (`dynamicColor: Boolean = true`)**: uses `dynamicLightColorScheme` / `dynamicDarkColorScheme` on Android 12+ (`Build.VERSION.SDK_INT >= Build.VERSION_CODES.S`, API 31+). On Android 10–11 (API 29–30) or when `dynamicColor = false`, falls back to the original mineral-cobalt / slate-teal `SuiteLightColorScheme` and `SuiteDarkColorScheme`.
- **Contrast mode (`SuiteContrastMode`)**:
  - `Standard` (default): WCAG AA (>= 4.5:1) verified static fallback palettes; respects Android 12+ dynamic colors when enabled.
  - `High`: WCAG AAA (>= 7.0:1) static high-contrast palettes (`SuiteHighContrastLightColorScheme` / `SuiteHighContrastDarkColorScheme`). Intentionally overrides dynamic wallpaper colors so contrast guarantees hold predictably.
- **Typography & Shapes**: `SuiteTypography` uses system `FontFamily.SansSerif` only (no network fonts) with `sp` line heights that scale cleanly under large font-scale settings. `SuiteShapes` defines original Material 3 rounded corner tokens (`6.dp` to `28.dp`).
- **Reduced motion**: `LocalSuiteReducedMotion` reads `Settings.Global.ANIMATOR_DURATION_SCALE == 0f` (with safe fallback and explicit override parameter for tests/previews). `SuiteLoadingState` switches indeterminate spinners to a static progress arc when reduced motion is active.
- **Edge-to-edge**: host apps can call `ComponentActivity.enableSuiteEdgeToEdge(darkTheme)` in `onCreate` or pass `applyEdgeToEdge = true` to `SuiteTheme`. `SuiteAppShell` consumes `WindowInsets.safeDrawing` by default.

## Public API, State & Callback Contract

All components are stateless, receive typed `@Immutable` state and explicit callbacks, and never own business logic, background jobs, or fake account data. When an optional callback is `null`, the corresponding button or interactive affordance is omitted (or disabled with accessible semantics where explicitly configured) rather than wired to a no-op placeholder.

| Component | Package | Key State / Callbacks |
| --- | --- | --- |
| `SuiteTheme` | `...design.theme` | `themeMode`, `dynamicColor`, `contrastMode`, `reducedMotion`, `applyEdgeToEdge` |
| `SuiteAppShell` | `...design.components` | `destinations: List<SuiteDestination>`, `selectedDestinationId`, `onDestinationSelected`, `windowSizeOverride`, `topBar`, `floatingActionButton` (independent of `railHeader`), `railFloatingActionButton`, `snackbarHost`, `railHeader`, `contentWindowInsets` |
| `SuiteTopAppBar` | `...design.components` | `title`, `subtitle`, `navigationAction: SuiteIconAction?`, `actions: List<SuiteIconAction>`, `scrollBehavior` |
| `SuiteLoadingState` | `...design.components` | `title`, `message`, `progress: Float?`, `onCancel: (() -> Unit)?` |
| `SuiteEmptyState` | `...design.components` | `icon`, `title`, `message`, `primaryAction`, `secondaryAction` |
| `SuiteErrorState` | `...design.components` | `title`, `message` (sanitized), `onRetry: (() -> Unit)?`, `secondaryAction` |
| `SuiteOfflineState` | `...design.components` | `title`, `message`, `onRetry: (() -> Unit)?`, `secondaryAction` |
| `SuiteDestructiveConfirmDialog` | `...design.components` | `title`, `message`, `impactNote`, `onConfirm: (() -> Unit)?`, `onDismiss`, `confirmEnabled` |
| `SuiteAccountStatusCard` | `...design.components` | `state: SuiteAccountStatusState` (`SignedOut`, `SignedIn`, `AttentionRequired`), `action: SuiteActionButton?` |
| `SuiteSectionHeader`, `SuiteListCell`, `SuiteSwitchCell` | `...design.components` | Headline/supporting text, optional icons, `checked`/`onCheckedChange`, `enabled`, `onClick` |
| `SuiteMediaGrid`, `SuiteMediaTile` | `...design.components` | `sections: List<SuiteMediaGridSection>`, `mediaContent` slot, `onItemClick`, `onItemLongClick`, responsive column bounds |

### Privacy-Preserving Account Status Contract

`SuiteAccountStatusState.SignedIn(displayLabel = null, ...)` intentionally renders generic resource-backed status text (`Account connected`) and a privacy note (`Account identifiers are hidden unless explicitly provided by this app.`). Exact identifiers (such as an email address) are never displayed unless the host app explicitly passes a non-blank `displayLabel`.

## How Each Suite App Consumes `:design`

Each independent app module (e.g., future `:photos`, `:drive`, `:notes`, `:calendar`, `:contacts`, `:reminders`) adds `implementation(project(":design"))` inside `android-suite/`:

- **Photos**: `SuiteAppShell` (Library / Albums / Settings destinations), `SuiteTopAppBar`, `SuiteMediaGrid` with the app's own local/authenticated thumbnail loader in `mediaContent`, `SuiteOfflineState` for cached-only browsing, and `SuiteDestructiveConfirmDialog` for delete/cache-purge flows.
- **Drive**: `SuiteAppShell`, `SuiteTopAppBar`, `SuiteSectionHeader` + `SuiteListCell` for folder/file rows, `SuiteLoadingState` / `SuiteErrorState` / `SuiteOfflineState`, and `SuiteDestructiveConfirmDialog` for deletions.
- **Notes / Reminders**: `SuiteAppShell`, `SuiteTopAppBar`, `SuiteListCell` / `SuiteSwitchCell` for checklist and preference rows, `SuiteEmptyState`, and `SuiteDestructiveConfirmDialog`.
- **Calendar / Contacts**: `SuiteAppShell`, `SuiteTopAppBar`, `SuiteSectionHeader` + `SuiteListCell` for grouped agenda/contact entries, `SuiteAccountStatusCard` for per-app account/region status, and `SuiteErrorState` / `SuiteOfflineState`.

## English Localization & RTL Strategy

- `design/src/main/res/values/strings.xml` provides the mandatory, complete English default for all built-in labels, plurals, status badges, and TalkBack descriptions.
- Navigation badges use `SuiteBadgeFormatter` (`java.text.NumberFormat.getIntegerInstance(locale)`) with localized overflow formatting (`suite_design_nav_badge_overflow_short`) and `<plurals name="suite_design_nav_badge_count">` so TalkBack announces the exact formatted count even when visual display caps at `99+`.
- `SuiteResourcesTest` audits production source files separately from `preview/` to prevent hardcoded visible UI literals from entering production components.
- Every resource key is prefixed with `suite_design_` to prevent collisions with host app resources and allow clean future translations (for example, `values-ru/strings.xml`).
- No hardcoded CJK text or raw exception strings appear in UI resources or defaults.
- Directional icons use `Icons.AutoMirrored.Rounded.*` and layouts use `Start`/`End` spacing for RTL compatibility.
- Error, offline, warning, and selection states always pair an explicit icon and text label/semantics with color, never relying on color alone.

## Limitations

- **No runtime network or sync integration**: `:design` is purely presentational and provides no iCloud client, authentication broker, or image fetcher.
- **Dynamic color contrast**: on Android 12+ with `dynamicColor = true` and `SuiteContrastMode.Standard`, palette hues come from the OS wallpaper engine (`dynamicLightColorScheme` / `dynamicDarkColorScheme`). Callers requiring guaranteed WCAG AAA contrast should select `SuiteContrastMode.High`.
- **Instrumented UI tests**: `SuiteComponentsTest` under `src/androidTest/` requires an Android emulator or device to execute `connectedDebugAndroidTest`; pure policy, WCAG contrast, layout breakpoint, and resource tests under `src/test/` run on the JVM via `testDebugUnitTest`.
