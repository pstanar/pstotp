package io.github.pstanar.pstotp.ui.screens

import android.app.Activity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import io.github.pstanar.pstotp.core.api.serverUrlFrom
import io.github.pstanar.pstotp.core.model.api.LoginCompleteResponse
import io.github.pstanar.pstotp.ui.components.ApprovalCodeCard
import io.github.pstanar.pstotp.ui.components.PasswordField
import io.github.pstanar.pstotp.ui.AuthViewModel
import io.github.pstanar.pstotp.ui.ConnectionState
import io.github.pstanar.pstotp.ui.VaultViewModel
import io.github.pstanar.pstotp.util.CredentialManagerHelper
import io.github.pstanar.pstotp.util.LocalServerAccessGate
import io.github.pstanar.pstotp.util.PasskeyCancelledException

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConnectServerScreen(
    authViewModel: AuthViewModel,
    vaultViewModel: VaultViewModel,
    onConnected: () -> Unit,
    onRegister: (serverUrl: String) -> Unit,
    onRecover: (serverUrl: String) -> Unit,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val networkGate = LocalServerAccessGate.current

    var serverUrl by remember { mutableStateOf("") }
    val apiUrl = serverUrlFrom(serverUrl)
    var email by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }

    // A recovery started earlier and still waiting out the hold period can be resumed from here.
    var resumableRecovery by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        authViewModel.authService.loadPendingRecovery()?.let {
            resumableRecovery = true
            if (serverUrl.isBlank()) serverUrl = it.serverUrl
        }
    }

    val connectionState by authViewModel.connectionState.collectAsStateWithLifecycle()
    val error by authViewModel.error.collectAsStateWithLifecycle()
    val pendingApproval by authViewModel.pendingApproval.collectAsStateWithLifecycle()
    val connecting = connectionState == ConnectionState.Connecting

    // Passkey "need password" state
    var passkeySignIn by remember { mutableStateOf<LoginCompleteResponse?>(null) }
    val needPassword = passkeySignIn != null

    // Passkey ceremony in progress
    var passkeyLoading by remember { mutableStateOf(false) }
    var passkeyError by remember { mutableStateOf<String?>(null) }

    fun leave() {
        authViewModel.leaveSignIn()
        onBack()
    }
    BackHandler(onBack = ::leave)

    fun signInWithPasskey() {
        passkeyLoading = true
        authViewModel.clearError()
        scope.launch {
            try {
                val begin = authViewModel.authService.beginPasskeyLogin(apiUrl, email.trim())
                val helper = CredentialManagerHelper(context as Activity)
                val assertionJson = helper.getPasskey(begin.publicKeyOptionsJson)
                passkeyLoading = false
                authViewModel.passkeyLogin(
                    serverUrl = apiUrl,
                    email = email.trim(),
                    ceremonyId = begin.ceremonyId,
                    assertionResponseJson = assertionJson,
                    deviceChallenge = begin.deviceChallenge,
                    onAdopted = vaultViewModel::reloadAfterKeyChange,
                    onSuccess = {
                        authViewModel.syncNow()
                        onConnected()
                    },
                    onNeedPassword = { signIn ->
                        passkeySignIn = signIn
                        password = ""
                    },
                )
            } catch (e: PasskeyCancelledException) {
                passkeyLoading = false
            } catch (e: Exception) {
                passkeyLoading = false
                passkeyError = e.message ?: "Passkey login failed"
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Connect to Server") },
                navigationIcon = {
                    IconButton(onClick = ::leave) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (needPassword) {
                // Passkey verified but need password for vault decryption
                Text(
                    "Passkey verified. Enter your account password to finish connecting.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                Spacer(modifier = Modifier.height(4.dp))

                PasswordField(
                    value = password,
                    onValueChange = { password = it; authViewModel.clearError(); passkeyError = null },
                    label = "Password",
                    enabled = !connecting,
                    modifier = Modifier.fillMaxWidth(),
                )

                if (error != null) {
                    Text(
                        error!!,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }

                Spacer(modifier = Modifier.height(8.dp))

                Button(
                    onClick = {
                        // Without the vault's own key its accounts could not move to the account's key.
                        if (!vaultViewModel.isUnlocked.value) {
                            authViewModel.setError("Vault is locked. Unlock it first.")
                            return@Button
                        }
                        authViewModel.passkeyUnlockWithPassword(
                            serverUrl = apiUrl,
                            email = email.trim(),
                            password = password,
                            signIn = passkeySignIn!!,
                            onAdopted = vaultViewModel::reloadAfterKeyChange,
                            onSuccess = {
                                authViewModel.syncNow()
                                onConnected()
                            },
                            onSignInOver = {
                                passkeySignIn = null
                                password = ""
                            },
                        )
                    },
                    enabled = !connecting && password.isNotEmpty(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    if (connecting) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(20.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimary,
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Unlocking...")
                    } else {
                        Text("Unlock")
                    }
                }

                TextButton(
                    onClick = {
                        passkeySignIn = null
                        password = ""
                        authViewModel.clearError()
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Back to login")
                }
            } else {
                // Normal login form
                pendingApproval?.let { ApprovalCodeCard(it) }

                Text(
                    "Connect to a PsTotp server for multi-device sync.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                Spacer(modifier = Modifier.height(4.dp))

                OutlinedTextField(
                    value = serverUrl,
                    onValueChange = { serverUrl = it; authViewModel.clearError(); passkeyError = null },
                    label = { Text("Server URL") },
                    placeholder = { Text("https://totp.example.com") },
                    singleLine = true,
                    enabled = !connecting && !passkeyLoading,
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Uri,
                        imeAction = ImeAction.Next,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )

                OutlinedTextField(
                    value = email,
                    onValueChange = { email = it; authViewModel.clearError(); passkeyError = null },
                    label = { Text("Email") },
                    singleLine = true,
                    enabled = !connecting && !passkeyLoading,
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Email,
                        imeAction = ImeAction.Next,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )

                PasswordField(
                    value = password,
                    onValueChange = { password = it; authViewModel.clearError(); passkeyError = null },
                    label = "Password",
                    enabled = !connecting && !passkeyLoading,
                    modifier = Modifier.fillMaxWidth(),
                )

                val displayError = error ?: passkeyError
                if (displayError != null) {
                    Text(
                        displayError,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }

                Spacer(modifier = Modifier.height(8.dp))

                Button(
                    onClick = {
                        networkGate.run(apiUrl) {
                            authViewModel.connect(
                                serverUrl = apiUrl,
                                email = email.trim(),
                                password = password,
                                onAdopted = vaultViewModel::reloadAfterKeyChange,
                                onSuccess = {
                                    authViewModel.syncNow()
                                    onConnected()
                                },
                            )
                        }
                    },
                    enabled = !connecting && !passkeyLoading && apiUrl.isNotEmpty() && email.isNotBlank() && password.isNotEmpty(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    if (connecting) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(20.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimary,
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Connecting...")
                    } else {
                        Text("Connect")
                    }
                }

                OutlinedButton(
                    onClick = {
                        networkGate.run(apiUrl) { signInWithPasskey() }
                    },
                    enabled = !connecting && !passkeyLoading && apiUrl.isNotEmpty() && email.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    if (passkeyLoading) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(20.dp),
                            strokeWidth = 2.dp,
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                    }
                    Text("Sign in with passkey")
                }

                TextButton(
                    onClick = { networkGate.run(apiUrl) { onRegister(apiUrl) } },
                    enabled = !connecting && !passkeyLoading && apiUrl.isNotEmpty(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Don't have an account? Create one")
                }

                TextButton(
                    onClick = { networkGate.run(apiUrl) { onRecover(apiUrl) } },
                    enabled = !connecting && !passkeyLoading && apiUrl.isNotEmpty(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(if (resumableRecovery) "Resume account recovery" else "Lost access? Recover account")
                }
            }
        }
    }
}
