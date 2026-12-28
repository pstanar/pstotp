package io.github.pstanar.pstotp.ui.components

import android.widget.Toast
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext

/**
 * Shown while the vault holds entries, [ids], that its key doesn't open. Lets the user delete them.
 *
 * @param mayDelete false if the key is more likely wrong than the entries damaged. Then it only tells how to repair that.
 * @param onDelete deletes the given entries, then tells whether that worked.
 */
@Composable
fun UnreadableEntriesNotice(
    ids: List<String>,
    mayDelete: Boolean,
    onDelete: (ids: List<String>, onComplete: (Boolean) -> Unit) -> Unit,
) {
    val context = LocalContext.current
    // What the dialog is about. A sync can change the entries while it is open.
    var confirming by remember { mutableStateOf<List<String>?>(null) }
    var deleting by remember { mutableStateOf(false) }

    WarningBanner(
        text = "${accounts(ids.size)} in your vault can't be opened with your vault key, so " +
            (if (ids.size == 1) "it isn't" else "they aren't") +
            " shown here. The rest of your vault is not affected. Tap for options.",
        onClick = { confirming = ids },
    )

    val chosen = confirming ?: return
    if (!mayDelete && !deleting) {
        AlertDialog(
            onDismissRequest = { confirming = null },
            title = { Text("Most accounts can't be opened") },
            text = {
                Text(
                    "This phone probably has the wrong vault key. If you use a server account, disconnect this phone in " +
                        "Settings and connect it again with your account password.",
                )
            },
            confirmButton = { TextButton(onClick = { confirming = null }) { Text("OK") } },
        )
    } else {
        AlertDialog(
            onDismissRequest = { if (!deleting) confirming = null },
            title = { Text("Delete ${accounts(chosen.size)}?") },
            text = {
                Text(
                    "If this phone is connected, it first fetches them from the server again. Those that still can't be " +
                        "opened are deleted from the server and all your devices. If it isn't connected, they are deleted " +
                        "from this phone only.\n\n" +
                        "First compare your accounts with your other devices. If one that is missing here opens there, " +
                        "don't delete: disconnect this phone in Settings and connect it again with your account password.",
                )
            },
            confirmButton = {
                TextButton(
                    enabled = !deleting,
                    onClick = {
                        deleting = true
                        onDelete(chosen) { deleted ->
                            deleting = false
                            confirming = null
                            if (!deleted) {
                                Toast.makeText(context, "Nothing was deleted. Try again later.", Toast.LENGTH_LONG).show()
                            }
                        }
                    },
                ) {
                    Text(if (deleting) "Deleting..." else "Delete", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(enabled = !deleting, onClick = { confirming = null }) { Text("Cancel") }
            },
        )
    }
}

private fun accounts(count: Int): String = if (count == 1) "1 account" else "$count accounts"
