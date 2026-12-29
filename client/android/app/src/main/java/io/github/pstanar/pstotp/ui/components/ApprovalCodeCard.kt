package io.github.pstanar.pstotp.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import io.github.pstanar.pstotp.core.model.api.DeviceDto
import io.github.pstanar.pstotp.ui.PendingApproval

/** Shows the code that approves this device. */
@Composable
fun ApprovalCodeCard(pending: PendingApproval) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("This device needs approval", style = MaterialTheme.typography.titleMedium)
            Text(
                "On a device you already use, open Settings > Devices, choose \"${DeviceDto.DEVICE_NAME}\" and enter " +
                    "this code:",
                style = MaterialTheme.typography.bodyMedium,
            )
            SelectionContainer(modifier = Modifier.align(Alignment.CenterHorizontally)) {
                Text(pending.code, style = MaterialTheme.typography.headlineMedium, fontFamily = FontFamily.Monospace)
            }
            Text("Then sign in here again as ${pending.email}.", style = MaterialTheme.typography.bodyMedium)
        }
    }
}
