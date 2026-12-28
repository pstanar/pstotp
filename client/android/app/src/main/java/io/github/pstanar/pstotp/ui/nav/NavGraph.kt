package io.github.pstanar.pstotp.ui.nav

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import io.github.pstanar.pstotp.ui.AuthViewModel
import io.github.pstanar.pstotp.ui.ConnectionState
import io.github.pstanar.pstotp.ui.VaultViewModel
import io.github.pstanar.pstotp.ui.components.ConflictCopiesDialog
import io.github.pstanar.pstotp.ui.screens.AddAccountScreen
import io.github.pstanar.pstotp.ui.screens.AuditScreen
import io.github.pstanar.pstotp.ui.screens.ChangePasswordScreen
import io.github.pstanar.pstotp.ui.screens.ConnectServerScreen
import io.github.pstanar.pstotp.ui.screens.DevicesScreen
import io.github.pstanar.pstotp.ui.screens.EditAccountScreen
import io.github.pstanar.pstotp.ui.screens.PasskeyManagementScreen
import io.github.pstanar.pstotp.ui.screens.RecoveryScreen
import io.github.pstanar.pstotp.ui.screens.RegenerateCodesScreen
import io.github.pstanar.pstotp.ui.screens.RegisterScreen
import io.github.pstanar.pstotp.ui.screens.SettingsScreen
import io.github.pstanar.pstotp.ui.screens.SetupScreen
import io.github.pstanar.pstotp.ui.screens.UnlockScreen
import io.github.pstanar.pstotp.ui.screens.UnsavedRecoveryCodesDialog
import io.github.pstanar.pstotp.ui.screens.VaultScreen

object Routes {
    const val SETUP = "setup"
    const val UNLOCK = "unlock"
    const val VAULT = "vault"
    const val ADD_ACCOUNT = "add_account"
    const val EDIT_ACCOUNT = "edit_account/{entryId}"
    const val SETTINGS = "settings"
    const val CONNECT_SERVER = "connect_server"
    const val REGISTER = "register/{serverUrl}"
    const val DEVICES = "devices"
    const val CHANGE_PASSWORD = "change_password"
    const val RECOVERY = "recovery/{serverUrl}"
    const val AUDIT_LOG = "audit_log"
    const val REGENERATE_CODES = "regenerate_codes"
    const val PASSKEYS = "passkeys"

    fun editAccount(entryId: String) = "edit_account/$entryId"
    fun register(serverUrl: String) = "register/${java.net.URLEncoder.encode(serverUrl, "UTF-8")}"
    fun recovery(serverUrl: String) = "recovery/${java.net.URLEncoder.encode(serverUrl, "UTF-8")}"
}

/**
 * Opens the password change when a reset is forced, once per unlock. It waits for the vault or settings screen, so it
 * can't be popped by a screen that is finishing a connect.
 */
@Composable
fun PasswordResetPrompt(navController: NavHostController, authViewModel: AuthViewModel, isUnlocked: Boolean) {
    val required by authViewModel.passwordResetRequired.collectAsStateWithLifecycle()
    val connection by authViewModel.connectionState.collectAsStateWithLifecycle()
    val route = navController.currentBackStackEntryAsState().value?.destination?.route
    var prompted by rememberSaveable { mutableStateOf(false) }

    LaunchedEffect(required, isUnlocked, connection, route) {
        if (!required || !isUnlocked) {
            prompted = false
        } else if (!prompted && connection == ConnectionState.Connected &&
            (route == Routes.VAULT || route == Routes.SETTINGS)
        ) {
            prompted = true
            navController.navigate(Routes.CHANGE_PASSWORD)
        }
    }
}

/**
 * Shows new recovery codes on top of whatever screen is open, until the user has saved them. A lock hides them, and the
 * next unlock shows them again.
 */
@Composable
fun RecoveryCodesPrompt(navController: NavHostController, viewModel: VaultViewModel, authViewModel: AuthViewModel) {
    val codes by viewModel.recoveryCodesToSave.collectAsStateWithLifecycle()
    if (codes.isEmpty()) return
    UnsavedRecoveryCodesDialog(
        codes = codes,
        onSaved = {
            viewModel.confirmRecoveryCodesSaved {
                // The screens that made the codes have nothing left to do.
                when (navController.currentDestination?.route) {
                    Routes.CONNECT_SERVER, Routes.REGISTER, Routes.RECOVERY ->
                        navController.popBackStack(Routes.VAULT, inclusive = false)
                    Routes.REGENERATE_CODES -> navController.popBackStack()
                }
                authViewModel.syncNow()
            }
        },
    )
}

/** Tells which accounts a sync added because of a conflict. A lock hides the names until the next unlock. */
@Composable
fun ConflictCopiesPrompt(authViewModel: AuthViewModel, isUnlocked: Boolean) {
    val names by authViewModel.conflictCopies.collectAsStateWithLifecycle()
    if (isUnlocked && names.isNotEmpty()) ConflictCopiesDialog(names, onSeen = authViewModel::confirmConflictCopiesSeen)
}

@Composable
fun AppNavGraph(
    navController: NavHostController,
    startDestination: String,
    viewModel: VaultViewModel,
    authViewModel: AuthViewModel,
) {
    NavHost(navController = navController, startDestination = startDestination) {

        composable(Routes.SETUP) {
            SetupScreen(
                viewModel = viewModel,
                onSetupComplete = {
                    navController.navigate(Routes.VAULT) {
                        popUpTo(Routes.SETUP) { inclusive = true }
                    }
                },
            )
        }

        composable(Routes.UNLOCK) {
            UnlockScreen(
                viewModel = viewModel,
                authViewModel = authViewModel,
                onUnlocked = {
                    navController.navigate(Routes.VAULT) {
                        popUpTo(Routes.UNLOCK) { inclusive = true }
                    }
                },
            )
        }

        composable(Routes.VAULT) {
            val recoveryOutdated by authViewModel.recoveryOutdated.collectAsStateWithLifecycle()
            VaultScreen(
                viewModel = viewModel,
                onAddAccount = { navController.navigate(Routes.ADD_ACCOUNT) },
                onEditAccount = { entryId -> navController.navigate(Routes.editAccount(entryId)) },
                onSettings = { navController.navigate(Routes.SETTINGS) },
                onLock = {
                    viewModel.lock()
                    navController.navigate(Routes.UNLOCK) {
                        popUpTo(Routes.VAULT) { inclusive = true }
                    }
                },
                recoveryOutdated = recoveryOutdated,
                onRegenerateCodes = { navController.navigate(Routes.REGENERATE_CODES) },
            )
        }

        composable(Routes.ADD_ACCOUNT) {
            AddAccountScreen(
                viewModel = viewModel,
                onAccountAdded = { navController.popBackStack() },
                onCancel = { navController.popBackStack() },
            )
        }

        composable(Routes.EDIT_ACCOUNT) { backStackEntry ->
            val entryId = backStackEntry.arguments?.getString("entryId") ?: return@composable
            EditAccountScreen(
                viewModel = viewModel,
                entryId = entryId,
                onSaved = { navController.popBackStack() },
                onCancel = { navController.popBackStack() },
            )
        }

        composable(Routes.SETTINGS) {
            SettingsScreen(
                onBack = { navController.popBackStack() },
                viewModel = viewModel,
                authViewModel = authViewModel,
                onConnectServer = { navController.navigate(Routes.CONNECT_SERVER) },
                onDevices = { navController.navigate(Routes.DEVICES) },
                onChangePassword = { navController.navigate(Routes.CHANGE_PASSWORD) },
                onAuditLog = { navController.navigate(Routes.AUDIT_LOG) },
                onRegenerateCodes = { navController.navigate(Routes.REGENERATE_CODES) },
                onPasskeys = { navController.navigate(Routes.PASSKEYS) },
            )
        }

        composable(Routes.CONNECT_SERVER) {
            ConnectServerScreen(
                authViewModel = authViewModel,
                vaultViewModel = viewModel,
                onConnected = { navController.popBackStack() },
                onRegister = { serverUrl -> navController.navigate(Routes.register(serverUrl)) },
                onRecover = { serverUrl -> navController.navigate(Routes.recovery(serverUrl)) },
                onBack = { navController.popBackStack() },
            )
        }

        composable(Routes.REGISTER) { backStackEntry ->
            val serverUrl = backStackEntry.arguments?.getString("serverUrl")
                ?.let { java.net.URLDecoder.decode(it, "UTF-8") } ?: return@composable
            RegisterScreen(
                authViewModel = authViewModel,
                serverUrl = serverUrl,
                onAdopted = viewModel::reloadAfterKeyChange,
                onBack = { navController.popBackStack() },
            )
        }

        composable(Routes.DEVICES) {
            DevicesScreen(
                authViewModel = authViewModel,
                vaultViewModel = viewModel,
                onBack = { navController.popBackStack() },
            )
        }

        composable(Routes.RECOVERY) { backStackEntry ->
            val serverUrl = backStackEntry.arguments?.getString("serverUrl")
                ?.let { java.net.URLDecoder.decode(it, "UTF-8") } ?: return@composable
            RecoveryScreen(
                authViewModel = authViewModel,
                serverUrl = serverUrl,
                onAdopted = viewModel::reloadAfterKeyChange,
                onBack = { navController.popBackStack() },
            )
        }

        composable(Routes.CHANGE_PASSWORD) {
            ChangePasswordScreen(
                authViewModel = authViewModel,
                vaultViewModel = viewModel,
                // The change goes on if the user leaves or the vault locks. Then another screen is open by the time it ends.
                onBack = { navController.popBackStack(Routes.CHANGE_PASSWORD, inclusive = true) },
            )
        }

        composable(Routes.AUDIT_LOG) {
            AuditScreen(
                authViewModel = authViewModel,
                onBack = { navController.popBackStack() },
            )
        }

        composable(Routes.REGENERATE_CODES) {
            RegenerateCodesScreen(
                authViewModel = authViewModel,
                vaultViewModel = viewModel,
                onBack = { navController.popBackStack() },
            )
        }

        composable(Routes.PASSKEYS) {
            PasskeyManagementScreen(
                authViewModel = authViewModel,
                onBack = { navController.popBackStack() },
            )
        }
    }
}
