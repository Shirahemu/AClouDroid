package app.acloudroid.suite.photos.ui

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.view.WindowManager
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.Contrast
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.PrivacyTip
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import app.acloudroid.suite.design.components.SuiteAccountStatusCard
import app.acloudroid.suite.design.components.SuiteAccountStatusState
import app.acloudroid.suite.design.components.SuiteActionButton
import app.acloudroid.suite.design.components.SuiteListCell
import androidx.compose.material3.CircularProgressIndicator
import app.acloudroid.suite.design.components.SuiteSectionHeader
import app.acloudroid.suite.design.components.SuiteSwitchCell
import app.acloudroid.suite.design.theme.SuiteContrastMode
import app.acloudroid.suite.design.theme.SuiteSpacing
import app.acloudroid.suite.design.theme.SuiteThemeMode
import app.acloudroid.suite.photos.data.PlatformPhotosBackendFactory
import app.acloudroid.suite.photos.R
import app.acloudroid.suite.photos.model.PhotosCleanupReason
import app.acloudroid.suite.photos.model.PhotosDebugScenario
import app.acloudroid.suite.photos.model.PhotosRegion
import app.acloudroid.suite.photos.model.PhotosSessionState
import app.acloudroid.suite.photos.model.PhotosUiState

@Composable
fun AccountScreen(
    uiState: PhotosUiState,
    onConsentChanged: (Boolean) -> Unit,
    onRegionSelected: (PhotosRegion) -> Unit,
    onStartSignIn: (accountIdentifier: String, password: String) -> Unit,
    onSubmitTwoFactor: (code: String) -> Unit,
    onCancelAuth: () -> Unit,
    onRequestLogout: () -> Unit,
    onRetryLogoutCleanup: () -> Unit,
    onThemeModeChanged: (SuiteThemeMode) -> Unit,
    onDynamicColorChanged: (Boolean) -> Unit,
    onContrastModeChanged: (SuiteContrastMode) -> Unit,
    onRequestClearCache: () -> Unit,
    onSelectDebugScenario: (PhotosDebugScenario) -> Unit,
    modifier: Modifier = Modifier,
) {
    // Protect credential and 2FA inputs against screenshots and recents previews.
    SecureWindowEffect()

    // Keep credential and 2FA inputs strictly in transient in-memory state (never persisted across saved state).
    var accountInput by remember { mutableStateOf("") }
    var passwordInput by remember { mutableStateOf("") }
    var passwordVisible by remember { mutableStateOf(false) }
    var twoFactorInput by remember { mutableStateOf("") }

    val preview = PlatformPhotosBackendFactory.previewExample.takeIf { uiState.isDebugFixtureBackend }

    val accountCardState = when (val session = uiState.session) {
        is PhotosSessionState.Initializing,
        is PhotosSessionState.Disconnected,
        is PhotosSessionState.Authenticating,
        is PhotosSessionState.LoggingOut,
        -> SuiteAccountStatusState.SignedOut

        is PhotosSessionState.CleanupPending -> SuiteAccountStatusState.AttentionRequired(
            reasonLabel = stringResource(cleanupReasonMessageRes(session.reason)),
        )

        is PhotosSessionState.TwoFactorRequired,
        is PhotosSessionState.VerifyingTwoFactor,
        -> SuiteAccountStatusState.AttentionRequired(
            reasonLabel = stringResource(R.string.photos_account_attention_two_factor),
        )

        is PhotosSessionState.SignedIn -> SuiteAccountStatusState.SignedIn(
            displayLabel = session.displayLabel,
            regionLabel = stringResource(session.region.toShortLabelRes()),
            syncStatusLabel = if (session.isSyntheticFixture) {
                stringResource(R.string.photos_account_signed_in_sync_summary)
            } else {
                null
            },
            isLocalOnly = session.isSyntheticFixture,
        )
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(vertical = SuiteSpacing.sm)
            .testTag("photos_account_screen"),
        verticalArrangement = Arrangement.spacedBy(SuiteSpacing.sm),
    ) {
        SuiteSectionHeader(title = stringResource(R.string.photos_account_section_connection))

        SuiteAccountStatusCard(
            state = accountCardState,
            action = when (uiState.session) {
                is PhotosSessionState.SignedIn -> SuiteActionButton(
                    labelRes = R.string.photos_logout_action,
                    onClick = onRequestLogout,
                )

                is PhotosSessionState.CleanupPending -> SuiteActionButton(
                    labelRes = R.string.photos_cleanup_retry_action,
                    onClick = onRetryLogoutCleanup,
                )

                else -> null
            },
            modifier = Modifier.padding(horizontal = SuiteSpacing.md),
        )

        SuiteSectionHeader(title = stringResource(R.string.photos_account_section_consent))
        SuiteSwitchCell(
            headline = stringResource(R.string.photos_consent_switch_title),
            supportingText = stringResource(R.string.photos_consent_switch_summary),
            leadingIcon = Icons.Rounded.PrivacyTip,
            checked = uiState.consentGranted,
            onCheckedChange = onConsentChanged,
            modifier = Modifier.testTag("photos_consent_switch"),
        )

        SuiteSectionHeader(title = stringResource(R.string.photos_account_section_region))
        val regionEditable = uiState.session !is PhotosSessionState.Initializing &&
            uiState.session !is PhotosSessionState.SignedIn &&
            uiState.session !is PhotosSessionState.LoggingOut &&
            uiState.session !is PhotosSessionState.CleanupPending
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = SuiteSpacing.md),
            horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
        ) {
            PhotosRegion.entries.forEach { region ->
                val labelRes = when (region) {
                    PhotosRegion.Global -> R.string.photos_region_global_label
                    PhotosRegion.ChinaMainland -> R.string.photos_region_china_label
                }
                FilterChip(
                    selected = uiState.selectedRegion == region,
                    onClick = { onRegionSelected(region) },
                    enabled = regionEditable,
                    leadingIcon = {
                        Icon(imageVector = Icons.Rounded.Public, contentDescription = null)
                    },
                    label = { Text(text = stringResource(labelRes)) },
                    modifier = Modifier.testTag("photos_region_${region.name.lowercase()}"),
                )
            }
        }

        if (uiState.session !is PhotosSessionState.SignedIn) {
            SuiteSectionHeader(title = stringResource(R.string.photos_account_section_signin))
            AuthSectionCard(
                uiState = uiState,
                accountInput = accountInput,
                onAccountChange = { accountInput = it },
                passwordInput = passwordInput,
                onPasswordChange = { passwordInput = it },
                passwordVisible = passwordVisible,
                onTogglePasswordVisible = { passwordVisible = !passwordVisible },
                twoFactorInput = twoFactorInput,
                onTwoFactorChange = { input ->
                    twoFactorInput = input.filter { it.isDigit() }.take(6)
                },
                onSubmitSignIn = {
                    val submittedAccount = preview?.first ?: accountInput
                    val submittedPassword = preview?.second ?: passwordInput
                    passwordInput = ""
                    onStartSignIn(submittedAccount, submittedPassword)
                },
                onSubmitTwoFactor = {
                    val submittedCode = preview?.third ?: twoFactorInput
                    twoFactorInput = ""
                    onSubmitTwoFactor(submittedCode)
                },
                onCancelAuth = {
                    passwordInput = ""
                    twoFactorInput = ""
                    onCancelAuth()
                },
                onRetryLogoutCleanup = onRetryLogoutCleanup,
            )
        }

        HorizontalDivider(modifier = Modifier.padding(vertical = SuiteSpacing.xs))

        SuiteSectionHeader(title = stringResource(R.string.photos_account_section_appearance))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = SuiteSpacing.md),
            horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
        ) {
            SuiteThemeMode.entries.forEach { mode ->
                val labelRes = when (mode) {
                    SuiteThemeMode.System -> R.string.photos_theme_mode_system
                    SuiteThemeMode.Light -> R.string.photos_theme_mode_light
                    SuiteThemeMode.Dark -> R.string.photos_theme_mode_dark
                }
                FilterChip(
                    selected = uiState.appearance.themeMode == mode,
                    onClick = { onThemeModeChanged(mode) },
                    label = { Text(text = stringResource(labelRes)) },
                )
            }
        }
        SuiteSwitchCell(
            headline = stringResource(R.string.photos_dynamic_color_title),
            supportingText = stringResource(R.string.photos_dynamic_color_summary),
            leadingIcon = Icons.Rounded.Palette,
            checked = uiState.appearance.dynamicColor,
            onCheckedChange = onDynamicColorChanged,
        )
        SuiteSwitchCell(
            headline = stringResource(R.string.photos_high_contrast_title),
            supportingText = stringResource(R.string.photos_high_contrast_summary),
            leadingIcon = Icons.Rounded.Contrast,
            checked = uiState.appearance.contrastMode == SuiteContrastMode.High,
            onCheckedChange = { high ->
                onContrastModeChanged(
                    if (high) SuiteContrastMode.High else SuiteContrastMode.Standard,
                )
            },
        )

        HorizontalDivider(modifier = Modifier.padding(vertical = SuiteSpacing.xs))

        SuiteSectionHeader(title = stringResource(R.string.photos_account_section_cache))
        val formattedCacheBytes = formatByteSize(uiState.cacheStats.totalBytes)
        val cacheSummary = pluralStringResource(
            id = R.plurals.photos_cache_status_summary,
            count = uiState.cacheStats.fileCount,
            uiState.cacheStats.fileCount,
            formattedCacheBytes,
        )
        SuiteListCell(
            headline = stringResource(R.string.photos_cache_status_title),
            supportingText = cacheSummary,
            leadingIcon = Icons.Rounded.Storage,
        )
        SuiteListCell(
            headline = stringResource(R.string.photos_cache_clear_action),
            leadingIcon = Icons.Rounded.DeleteOutline,
            enabled = uiState.cacheStats.fileCount > 0,
            onClick = if (uiState.cacheStats.fileCount > 0) onRequestClearCache else null,
            modifier = Modifier.testTag("photos_clear_cache_row"),
        )

        if (uiState.isDebugFixtureBackend) {
            HorizontalDivider(modifier = Modifier.padding(vertical = SuiteSpacing.xs))
            SuiteSectionHeader(title = stringResource(R.string.photos_account_section_debug_fixtures))
            DebugFixtureControls(
                selectedScenario = uiState.debugScenario,
                onSelectScenario = onSelectDebugScenario,
            )
        }
    }
}

/** This card lives inside AccountScreen's verticalScroll: never nest a full-screen scrolling state here. */
@Composable
private fun AccountInlineProgress(
    title: String,
    message: String,
    onCancel: (() -> Unit)?,
    cancelLabelRes: Int = R.string.photos_action_cancel,
) {
    Column(verticalArrangement = Arrangement.spacedBy(SuiteSpacing.sm)) {
        CircularProgressIndicator()
        Text(text = title, style = MaterialTheme.typography.titleMedium)
        Text(text = message, style = MaterialTheme.typography.bodyMedium)
        if (onCancel != null) {
            OutlinedButton(onClick = onCancel) { Text(text = stringResource(cancelLabelRes)) }
        }
    }
}

@Composable
private fun AuthSectionCard(
    uiState: PhotosUiState,
    accountInput: String,
    onAccountChange: (String) -> Unit,
    passwordInput: String,
    onPasswordChange: (String) -> Unit,
    passwordVisible: Boolean,
    onTogglePasswordVisible: () -> Unit,
    twoFactorInput: String,
    onTwoFactorChange: (String) -> Unit,
    onSubmitSignIn: () -> Unit,
    onSubmitTwoFactor: () -> Unit,
    onCancelAuth: () -> Unit,
    onRetryLogoutCleanup: () -> Unit,
) {
    val preview = uiState.isDebugFixtureBackend && PlatformPhotosBackendFactory.previewExample != null
    OutlinedCard(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = SuiteSpacing.md)
            .testTag("photos_auth_card"),
        shape = MaterialTheme.shapes.large,
    ) {
        Column(
            modifier = Modifier.padding(SuiteSpacing.md),
            verticalArrangement = Arrangement.spacedBy(SuiteSpacing.sm),
        ) {
            when (uiState.session) {
                is PhotosSessionState.Initializing -> {
                    AccountInlineProgress(
                        title = stringResource(R.string.photos_startup_loading_title),
                        message = stringResource(R.string.photos_startup_loading_message),
                        onCancel = null,
                    )
                }

                is PhotosSessionState.LoggingOut -> {
                    AccountInlineProgress(
                        title = stringResource(R.string.photos_logout_loading_title),
                        message = stringResource(R.string.photos_logout_loading_message),
                        onCancel = null,
                    )
                }

                is PhotosSessionState.CleanupPending -> {
                    val cleanupSession = uiState.session as PhotosSessionState.CleanupPending
                    Text(
                        text = stringResource(R.string.photos_cleanup_pending_title),
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        text = stringResource(cleanupReasonMessageRes(cleanupSession.reason)),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (uiState.authError != null) {
                        AuthErrorNotice(errorMessage = stringResource(uiState.authError.toStringRes()))
                    }
                    Button(
                        onClick = onRetryLogoutCleanup,
                        modifier = Modifier
                            .sizeIn(minHeight = SuiteSpacing.minTouchTarget)
                            .testTag("photos_retry_cleanup_button"),
                    ) {
                        Text(text = stringResource(R.string.photos_cleanup_retry_action))
                    }
                }

                is PhotosSessionState.Authenticating -> {
                    AccountInlineProgress(
                        title = stringResource(R.string.photos_auth_loading_title),
                        message = stringResource(R.string.photos_auth_loading_message),
                        onCancel = onCancelAuth,
                        cancelLabelRes = R.string.photos_action_cancel,
                    )
                }

                is PhotosSessionState.VerifyingTwoFactor -> {
                    AccountInlineProgress(
                        title = stringResource(R.string.photos_2fa_loading_title),
                        message = stringResource(R.string.photos_2fa_loading_message),
                        onCancel = onCancelAuth,
                        cancelLabelRes = R.string.photos_2fa_cancel,
                    )
                }

                is PhotosSessionState.TwoFactorRequired -> {
                    Text(
                        text = stringResource(R.string.photos_2fa_title),
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        text = stringResource(if (preview) R.string.photos_preview_challenge else R.string.photos_2fa_message),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (!preview) OutlinedTextField(
                        value = twoFactorInput,
                        onValueChange = onTwoFactorChange,
                        label = { Text(text = stringResource(R.string.photos_2fa_code_label)) },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("photos_2fa_input"),
                    )
                    if (uiState.authError != null) {
                        AuthErrorNotice(errorMessage = stringResource(uiState.authError.toStringRes()))
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.xs)) {
                        Button(
                            onClick = onSubmitTwoFactor,
                            enabled = preview || twoFactorInput.length == 6,
                            modifier = Modifier
                                .sizeIn(minHeight = SuiteSpacing.minTouchTarget)
                                .testTag("photos_2fa_submit_button"),
                        ) {
                            Text(text = stringResource(if (preview) R.string.photos_preview_continue else R.string.photos_2fa_submit))
                        }
                        OutlinedButton(
                            onClick = onCancelAuth,
                            modifier = Modifier
                                .sizeIn(minHeight = SuiteSpacing.minTouchTarget)
                                .testTag("photos_2fa_cancel_button"),
                        ) {
                            Text(text = stringResource(R.string.photos_2fa_cancel))
                        }
                    }
                }

                else -> {
                    if (!uiState.isDebugFixtureBackend) {
                        Text(
                            text = stringResource(R.string.photos_auth_release_notice),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.testTag("photos_release_auth_notice"),
                        )
                    } else {
                        Text(
                            text = stringResource(R.string.photos_debug_hint_auth),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }

                    if (!preview) OutlinedTextField(
                        value = accountInput,
                        onValueChange = onAccountChange,
                        enabled = uiState.isDebugFixtureBackend && uiState.consentGranted,
                        label = { Text(text = stringResource(R.string.photos_auth_account_label)) },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("photos_auth_account_input"),
                    )

                    if (!preview) OutlinedTextField(
                        value = passwordInput,
                        onValueChange = onPasswordChange,
                        enabled = uiState.isDebugFixtureBackend && uiState.consentGranted,
                        label = { Text(text = stringResource(R.string.photos_auth_password_label)) },
                        singleLine = true,
                        visualTransformation = if (passwordVisible) {
                            VisualTransformation.None
                        } else {
                            PasswordVisualTransformation()
                        },
                        trailingIcon = {
                            IconButton(onClick = onTogglePasswordVisible) {
                                Icon(
                                    imageVector = if (passwordVisible) {
                                        Icons.Rounded.VisibilityOff
                                    } else {
                                        Icons.Rounded.Visibility
                                    },
                                    contentDescription = stringResource(
                                        if (passwordVisible) {
                                            R.string.photos_auth_password_toggle_hide
                                        } else {
                                            R.string.photos_auth_password_toggle_show
                                        },
                                    ),
                                )
                            }
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("photos_auth_password_input"),
                    )

                    if (!uiState.consentGranted) {
                        Text(
                            text = stringResource(R.string.photos_consent_required_note),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }

                    if (uiState.authError != null) {
                        AuthErrorNotice(errorMessage = stringResource(uiState.authError.toStringRes()))
                    }

                    Button(
                        onClick = onSubmitSignIn,
                        enabled = uiState.isDebugFixtureBackend && uiState.consentGranted,
                        modifier = Modifier
                            .sizeIn(minHeight = SuiteSpacing.minTouchTarget)
                            .testTag("photos_auth_submit_button"),
                    ) {
                        Text(text = stringResource(if (preview) R.string.photos_preview_start else R.string.photos_auth_submit))
                    }
                }
            }
        }
    }
}

@Composable
private fun AuthErrorNotice(errorMessage: String) {
    Surface(
        color = MaterialTheme.colorScheme.errorContainer,
        contentColor = MaterialTheme.colorScheme.onErrorContainer,
        shape = MaterialTheme.shapes.small,
        modifier = Modifier
            .fillMaxWidth()
            .testTag("photos_auth_error_notice"),
    ) {
        Text(
            text = errorMessage,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(SuiteSpacing.sm),
        )
    }
}

@Composable
private fun DebugFixtureControls(
    selectedScenario: PhotosDebugScenario,
    onSelectScenario: (PhotosDebugScenario) -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = SuiteSpacing.md)
            .testTag("photos_debug_fixture_controls"),
        verticalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
    ) {
        Text(
            text = stringResource(R.string.photos_debug_fixture_notice),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
        ) {
            PhotosDebugScenario.entries.forEach { scenario ->
                FilterChip(
                    selected = scenario == selectedScenario,
                    onClick = { onSelectScenario(scenario) },
                    leadingIcon = {
                        Icon(imageVector = Icons.Rounded.BugReport, contentDescription = null)
                    },
                    label = { Text(text = stringResource(scenario.toLabelRes())) },
                    modifier = Modifier.testTag("photos_debug_scenario_${scenario.name.lowercase()}"),
                )
            }
        }
    }
}

private fun cleanupReasonMessageRes(reason: PhotosCleanupReason): Int = when (reason) {
    PhotosCleanupReason.StartupStorageUncertain -> R.string.photos_cleanup_startup_uncertain_message
    PhotosCleanupReason.StartupCleanupFailed -> R.string.photos_cleanup_startup_failed_message
    PhotosCleanupReason.LogoutCleanupFailed -> R.string.photos_cleanup_pending_message
    PhotosCleanupReason.CommitUncertain -> R.string.photos_cleanup_commit_uncertain_message
}

@Composable
private fun SecureWindowEffect() {
    val context = LocalContext.current
    DisposableEffect(context) {
        val window = context.findActivity()?.window
        window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose {
            window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }
}

private tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}
