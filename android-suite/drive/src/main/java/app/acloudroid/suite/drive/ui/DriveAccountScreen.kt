package app.acloudroid.suite.drive.ui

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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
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
import app.acloudroid.suite.design.components.SuiteSectionHeader
import app.acloudroid.suite.design.components.SuiteSwitchCell
import app.acloudroid.suite.design.theme.SuiteContrastMode
import app.acloudroid.suite.design.theme.SuiteSpacing
import app.acloudroid.suite.design.theme.SuiteThemeMode
import app.acloudroid.suite.drive.R
import app.acloudroid.suite.drive.model.DriveDebugScenario
import app.acloudroid.suite.drive.model.DriveRegion
import app.acloudroid.suite.drive.model.DriveSessionState
import app.acloudroid.suite.drive.model.DriveUiState

@Composable
fun DriveAccountScreen(
    uiState: DriveUiState,
    onConsentChanged: (Boolean) -> Unit,
    onRegionSelected: (DriveRegion) -> Unit,
    onStartSignIn: (accountIdentifier: String, password: String) -> Unit,
    onSubmitTwoFactor: (code: String) -> Unit,
    onCancelAuth: () -> Unit,
    onRequestLogout: () -> Unit,
    onRetryLogoutCleanup: () -> Unit,
    onThemeModeChanged: (SuiteThemeMode) -> Unit,
    onDynamicColorChanged: (Boolean) -> Unit,
    onContrastModeChanged: (SuiteContrastMode) -> Unit,
    onRequestClearCache: () -> Unit,
    onSelectDebugScenario: (DriveDebugScenario) -> Unit,
    modifier: Modifier = Modifier,
) {
    SecureWindowEffect()

    // Strictly transient in-memory inputs; never saved to instance state.
    var accountInput by remember { mutableStateOf("") }
    var passwordInput by remember { mutableStateOf("") }
    var passwordVisible by remember { mutableStateOf(false) }
    var twoFactorInput by remember { mutableStateOf("") }

    // Wipe transient secret inputs whenever consent is revoked or region changes.
    LaunchedEffect(uiState.consentGranted, uiState.selectedRegion) {
        if (!uiState.consentGranted) {
            passwordInput = ""
            twoFactorInput = ""
            passwordVisible = false
        }
    }

    val accountCardState = when (val session = uiState.session) {
        is DriveSessionState.Disconnected,
        is DriveSessionState.Authenticating,
        is DriveSessionState.LoggingOut,
        -> SuiteAccountStatusState.SignedOut

        is DriveSessionState.CleanupPending -> SuiteAccountStatusState.AttentionRequired(
            reasonLabel = stringResource(session.reason.toMessageRes()),
        )

        is DriveSessionState.TwoFactorRequired,
        is DriveSessionState.VerifyingTwoFactor,
        -> SuiteAccountStatusState.AttentionRequired(
            reasonLabel = stringResource(R.string.drive_account_attention_two_factor),
        )

        is DriveSessionState.SignedIn -> SuiteAccountStatusState.SignedIn(
            displayLabel = session.displayLabel,
            regionLabel = stringResource(session.region.toShortLabelRes()),
            syncStatusLabel = if (session.isSyntheticFixture) {
                stringResource(R.string.drive_account_signed_in_sync_summary)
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
            .testTag("drive_account_screen"),
        verticalArrangement = Arrangement.spacedBy(SuiteSpacing.sm),
    ) {
        SuiteSectionHeader(title = stringResource(R.string.drive_account_section_connection))

        SuiteAccountStatusCard(
            state = accountCardState,
            action = when (uiState.session) {
                is DriveSessionState.SignedIn -> SuiteActionButton(
                    labelRes = R.string.drive_logout_action,
                    onClick = onRequestLogout,
                )

                is DriveSessionState.CleanupPending -> SuiteActionButton(
                    labelRes = R.string.drive_cleanup_retry_action,
                    onClick = onRetryLogoutCleanup,
                )

                else -> null
            },
            modifier = Modifier.padding(horizontal = SuiteSpacing.md),
        )

        SuiteSectionHeader(title = stringResource(R.string.drive_account_section_consent))
        SuiteSwitchCell(
            headline = stringResource(R.string.drive_consent_switch_title),
            supportingText = stringResource(R.string.drive_consent_switch_summary),
            leadingIcon = Icons.Rounded.PrivacyTip,
            checked = uiState.consentGranted,
            onCheckedChange = { granted ->
                if (!granted) {
                    passwordInput = ""
                    twoFactorInput = ""
                }
                onConsentChanged(granted)
            },
            modifier = Modifier.testTag("drive_consent_switch"),
        )

        SuiteSectionHeader(title = stringResource(R.string.drive_account_section_region))
        val regionEditable = uiState.session is DriveSessionState.Disconnected
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = SuiteSpacing.md),
            horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
        ) {
            DriveRegion.entries.forEach { region ->
                val labelRes = when (region) {
                    DriveRegion.Global -> R.string.drive_region_global_label
                    DriveRegion.ChinaMainland -> R.string.drive_region_china_label
                }
                FilterChip(
                    selected = uiState.selectedRegion == region,
                    onClick = {
                        passwordInput = ""
                        twoFactorInput = ""
                        onRegionSelected(region)
                    },
                    enabled = regionEditable,
                    leadingIcon = {
                        Icon(imageVector = Icons.Rounded.Public, contentDescription = null)
                    },
                    label = { Text(text = stringResource(labelRes)) },
                    modifier = Modifier.testTag("drive_region_${region.name.lowercase()}"),
                )
            }
        }

        if (uiState.session !is DriveSessionState.SignedIn) {
            SuiteSectionHeader(title = stringResource(R.string.drive_account_section_signin))
            DriveAuthSectionCard(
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
                    val submittedAccount = accountInput
                    val submittedPassword = passwordInput
                    passwordInput = ""
                    passwordVisible = false
                    onStartSignIn(submittedAccount, submittedPassword)
                },
                onSubmitTwoFactor = {
                    val submittedCode = twoFactorInput
                    twoFactorInput = ""
                    onSubmitTwoFactor(submittedCode)
                },
                onCancelAuth = {
                    passwordInput = ""
                    twoFactorInput = ""
                    passwordVisible = false
                    onCancelAuth()
                },
                onRetryLogoutCleanup = onRetryLogoutCleanup,
            )
        }

        HorizontalDivider(modifier = Modifier.padding(vertical = SuiteSpacing.xs))

        SuiteSectionHeader(title = stringResource(R.string.drive_account_section_appearance))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = SuiteSpacing.md),
            horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
        ) {
            SuiteThemeMode.entries.forEach { mode ->
                val labelRes = when (mode) {
                    SuiteThemeMode.System -> R.string.drive_theme_mode_system
                    SuiteThemeMode.Light -> R.string.drive_theme_mode_light
                    SuiteThemeMode.Dark -> R.string.drive_theme_mode_dark
                }
                FilterChip(
                    selected = uiState.appearance.themeMode == mode,
                    onClick = { onThemeModeChanged(mode) },
                    label = { Text(text = stringResource(labelRes)) },
                )
            }
        }
        SuiteSwitchCell(
            headline = stringResource(R.string.drive_dynamic_color_title),
            supportingText = stringResource(R.string.drive_dynamic_color_summary),
            leadingIcon = Icons.Rounded.Palette,
            checked = uiState.appearance.dynamicColor,
            onCheckedChange = onDynamicColorChanged,
        )
        SuiteSwitchCell(
            headline = stringResource(R.string.drive_high_contrast_title),
            supportingText = stringResource(R.string.drive_high_contrast_summary),
            leadingIcon = Icons.Rounded.Contrast,
            checked = uiState.appearance.contrastMode == SuiteContrastMode.High,
            onCheckedChange = { high ->
                onContrastModeChanged(
                    if (high) SuiteContrastMode.High else SuiteContrastMode.Standard,
                )
            },
        )

        HorizontalDivider(modifier = Modifier.padding(vertical = SuiteSpacing.xs))

        SuiteSectionHeader(title = stringResource(R.string.drive_account_section_cache))
        val formattedCacheBytes = formatByteSize(uiState.cacheStats.totalBytes)
        val cacheSummary = pluralStringResource(
            id = R.plurals.drive_cache_status_summary,
            count = uiState.cacheStats.fileCount,
            uiState.cacheStats.fileCount,
            formattedCacheBytes,
        )
        SuiteListCell(
            headline = stringResource(R.string.drive_cache_status_title),
            supportingText = cacheSummary,
            leadingIcon = Icons.Rounded.Storage,
        )
        SuiteListCell(
            headline = stringResource(R.string.drive_cache_clear_action),
            leadingIcon = Icons.Rounded.DeleteOutline,
            enabled = uiState.cacheStats.fileCount > 0,
            onClick = if (uiState.cacheStats.fileCount > 0) onRequestClearCache else null,
            modifier = Modifier.testTag("drive_clear_cache_row"),
        )

        if (uiState.isDebugFixtureBackend) {
            HorizontalDivider(modifier = Modifier.padding(vertical = SuiteSpacing.xs))
            SuiteSectionHeader(title = stringResource(R.string.drive_account_section_debug_fixtures))
            DriveDebugFixtureControls(
                selectedScenario = uiState.debugScenario,
                onSelectScenario = onSelectDebugScenario,
            )
        }
    }
}

@Composable
private fun DriveAuthSectionCard(
    uiState: DriveUiState,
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
    OutlinedCard(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = SuiteSpacing.md)
            .testTag("drive_auth_card"),
        shape = MaterialTheme.shapes.large,
    ) {
        Column(
            modifier = Modifier.padding(SuiteSpacing.md),
            verticalArrangement = Arrangement.spacedBy(SuiteSpacing.sm),
        ) {
            when (val session = uiState.session) {
                is DriveSessionState.LoggingOut -> {
                    DriveInlineStatus(
                        loading = true,
                        title = stringResource(R.string.drive_logout_loading_title),
                        message = stringResource(R.string.drive_logout_loading_message),
                        onAction = null,
                    )
                }

                is DriveSessionState.CleanupPending -> {
                    Text(
                        text = stringResource(R.string.drive_cleanup_pending_title),
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        text = stringResource(session.reason.toMessageRes()),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (uiState.authError != null) {
                        DriveAuthErrorNotice(errorMessage = stringResource(uiState.authError.toStringRes()))
                    }
                    Button(
                        onClick = onRetryLogoutCleanup,
                        modifier = Modifier
                            .sizeIn(minHeight = SuiteSpacing.minTouchTarget)
                            .testTag("drive_retry_cleanup_button"),
                    ) {
                        Text(text = stringResource(R.string.drive_cleanup_retry_action))
                    }
                }

                is DriveSessionState.Authenticating -> {
                    DriveInlineStatus(
                        loading = true,
                        title = stringResource(R.string.drive_auth_loading_title),
                        message = stringResource(R.string.drive_auth_loading_message),
                        onAction = onCancelAuth,
                        actionLabel = R.string.drive_action_cancel,
                    )
                }

                is DriveSessionState.VerifyingTwoFactor -> {
                    DriveInlineStatus(
                        loading = true,
                        title = stringResource(R.string.drive_2fa_loading_title),
                        message = stringResource(R.string.drive_2fa_loading_message),
                        onAction = onCancelAuth,
                        actionLabel = R.string.drive_2fa_cancel,
                    )
                }

                is DriveSessionState.TwoFactorRequired -> {
                    Text(
                        text = stringResource(R.string.drive_2fa_title),
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        text = stringResource(R.string.drive_2fa_message),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = twoFactorInput,
                        onValueChange = onTwoFactorChange,
                        label = { Text(text = stringResource(R.string.drive_2fa_code_label)) },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Number,
                            autoCorrectEnabled = false,
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("drive_2fa_input"),
                    )
                    if (uiState.authError != null) {
                        DriveAuthErrorNotice(errorMessage = stringResource(uiState.authError.toStringRes()))
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.xs)) {
                        Button(
                            onClick = onSubmitTwoFactor,
                            enabled = twoFactorInput.length == 6,
                            modifier = Modifier
                                .sizeIn(minHeight = SuiteSpacing.minTouchTarget)
                                .testTag("drive_2fa_submit_button"),
                        ) {
                            Text(text = stringResource(R.string.drive_2fa_submit))
                        }
                        OutlinedButton(
                            onClick = onCancelAuth,
                            modifier = Modifier
                                .sizeIn(minHeight = SuiteSpacing.minTouchTarget)
                                .testTag("drive_2fa_cancel_button"),
                        ) {
                            Text(text = stringResource(R.string.drive_2fa_cancel))
                        }
                    }
                }

                else -> {
                    if (!uiState.isSignInSupported) {
                        Text(
                            text = stringResource(R.string.drive_auth_disabled_notice),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.testTag("drive_disabled_auth_notice"),
                        )
                    } else {
                        Text(
                            text = stringResource(R.string.drive_debug_hint_auth),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }

                    val canEditCredentials = uiState.isSignInSupported && uiState.consentGranted
                    OutlinedTextField(
                        value = accountInput,
                        onValueChange = onAccountChange,
                        enabled = canEditCredentials,
                        label = { Text(text = stringResource(R.string.drive_auth_account_label)) },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Email,
                            autoCorrectEnabled = false,
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("drive_auth_account_input"),
                    )

                    OutlinedTextField(
                        value = passwordInput,
                        onValueChange = onPasswordChange,
                        enabled = canEditCredentials,
                        label = { Text(text = stringResource(R.string.drive_auth_password_label)) },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Password,
                            autoCorrectEnabled = false,
                        ),
                        visualTransformation = if (passwordVisible) {
                            VisualTransformation.None
                        } else {
                            PasswordVisualTransformation()
                        },
                        trailingIcon = {
                            IconButton(
                                onClick = onTogglePasswordVisible,
                                enabled = canEditCredentials,
                            ) {
                                Icon(
                                    imageVector = if (passwordVisible) {
                                        Icons.Rounded.VisibilityOff
                                    } else {
                                        Icons.Rounded.Visibility
                                    },
                                    contentDescription = stringResource(
                                        if (passwordVisible) {
                                            R.string.drive_auth_password_toggle_hide
                                        } else {
                                            R.string.drive_auth_password_toggle_show
                                        },
                                    ),
                                )
                            }
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("drive_auth_password_input"),
                    )

                    if (!uiState.consentGranted) {
                        Text(
                            text = stringResource(R.string.drive_consent_required_note),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }

                    if (uiState.authError != null) {
                        DriveAuthErrorNotice(errorMessage = stringResource(uiState.authError.toStringRes()))
                    }

                    Button(
                        onClick = onSubmitSignIn,
                        enabled = canEditCredentials,
                        modifier = Modifier
                            .sizeIn(minHeight = SuiteSpacing.minTouchTarget)
                            .testTag("drive_auth_submit_button"),
                    ) {
                        Text(text = stringResource(R.string.drive_auth_submit))
                    }
                }
            }
        }
    }
}

@Composable
private fun DriveAuthErrorNotice(errorMessage: String) {
    Surface(
        color = MaterialTheme.colorScheme.errorContainer,
        contentColor = MaterialTheme.colorScheme.onErrorContainer,
        shape = MaterialTheme.shapes.small,
        modifier = Modifier
            .fillMaxWidth()
            .testTag("drive_auth_error_notice"),
    ) {
        Text(
            text = errorMessage,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(SuiteSpacing.sm),
        )
    }
}

@Composable
private fun DriveDebugFixtureControls(
    selectedScenario: DriveDebugScenario,
    onSelectScenario: (DriveDebugScenario) -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = SuiteSpacing.md)
            .testTag("drive_debug_fixture_controls"),
        verticalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
    ) {
        Text(
            text = stringResource(R.string.drive_debug_fixture_notice),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(SuiteSpacing.xs),
        ) {
            DriveDebugScenario.entries.forEach { scenario ->
                FilterChip(
                    selected = scenario == selectedScenario,
                    onClick = { onSelectScenario(scenario) },
                    leadingIcon = {
                        Icon(imageVector = Icons.Rounded.BugReport, contentDescription = null)
                    },
                    label = { Text(text = stringResource(scenario.toLabelRes())) },
                    modifier = Modifier.testTag("drive_debug_scenario_${scenario.name.lowercase()}"),
                )
            }
        }
    }
}
