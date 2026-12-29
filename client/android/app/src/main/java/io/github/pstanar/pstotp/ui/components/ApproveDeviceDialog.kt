package io.github.pstanar.pstotp.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import io.github.pstanar.pstotp.core.model.api.DeviceInfoDto
import io.github.pstanar.pstotp.core.sync.DeviceApproval.Result
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle

/** @param approve sends the vault key to the device if the typed code is right. */
@Composable
fun ApproveDeviceDialog(
    device: DeviceInfoDto,
    approve: suspend (typedCode: String) -> Result,
    onApproved: () -> Unit,
    onDismiss: () -> Unit,
) {
    var code by remember { mutableStateOf("") }
    var working by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    fun submit() {
        working = true
        error = null
        scope.launch {
            try {
                when (approve(code)) {
                    Result.APPROVED -> onApproved()
                    Result.WRONG_CODE ->
                        error = "This code belongs to another device. Check it, or reject the request."
                    Result.CODE_IN_NAME ->
                        error = "The name of this device contains its code, which only a dishonest request does. Reject it."
                    Result.LOCKED -> error = "Vault is locked. Unlock it first."
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = "Approve failed: ${e.message}"
            } finally {
                working = false
            }
        }
    }

    AlertDialog(
        onDismissRequest = { if (!working) onDismiss() },
        title = { Text("Approve \"${device.deviceName}\"?") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                device.requestedAt?.let { Text("Requested ${localTime(it)}") }
                OutlinedTextField(
                    value = code,
                    onValueChange = { code = it; error = null },
                    label = { Text("Enter the code shown on that device") },
                    singleLine = true,
                    enabled = !working,
                    textStyle = MaterialTheme.typography.bodyLarge.copy(fontFamily = FontFamily.Monospace),
                    keyboardOptions = KeyboardOptions(
                        capitalization = KeyboardCapitalization.Characters,
                        autoCorrectEnabled = false,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )
                Text("Only read it from the device itself. If you aren't signing in on another device, choose Reject.")
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            TextButton(onClick = ::submit, enabled = !working && code.isNotBlank()) {
                Text(if (working) "Checking..." else "Approve")
            }
        },
        dismissButton = { TextButton(onClick = onDismiss, enabled = !working) { Text("Cancel") } },
    )
}

private fun localTime(iso: String): String = try {
    DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT)
        .withZone(ZoneId.systemDefault()).format(Instant.parse(iso))
} catch (_: Exception) {
    iso
}
