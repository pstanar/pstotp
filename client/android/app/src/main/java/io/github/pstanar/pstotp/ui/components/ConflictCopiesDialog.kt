package io.github.pstanar.pstotp.ui.components

import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier

/** Names the accounts that a sync added, because they were changed on this device and on another one. */
@Composable
fun ConflictCopiesDialog(names: List<String>, onSeen: () -> Unit) {
    AlertDialog(
        onDismissRequest = {}, // Only the button: a tap next to it would lose the names.
        title = { Text("Both versions kept") },
        text = {
            Text(
                "You changed these accounts here, and they were changed or deleted on another device too. " +
                    "Your version was added as a separate account:\n\n" +
                    names.joinToString("\n") { "• $it" } +
                    "\n\nCheck which version's codes work, then delete the one you don't need.",
                modifier = Modifier.verticalScroll(rememberScrollState()),
            )
        },
        confirmButton = { TextButton(onClick = onSeen) { Text("OK") } },
    )
}
