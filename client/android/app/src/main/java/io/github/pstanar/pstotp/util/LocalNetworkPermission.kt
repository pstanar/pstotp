package io.github.pstanar.pstotp.util

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import io.github.pstanar.pstotp.core.util.LocalNetwork
import io.github.pstanar.pstotp.core.util.LocalNetworkGate

/** Android 17 blocks the local network for an app without this permission: connections just time out. */
object LocalNetworkPermission {

    /** Only used on Android 17 and later, see [isMissing]. */
    @SuppressLint("InlinedApi")
    const val NAME = Manifest.permission.ACCESS_LOCAL_NETWORK

    private const val BLOCKED_MESSAGE = "Could not reach the server on your local network. " +
        "Allow \"Nearby devices\" for PsTotp in Android's app settings, then try again."

    fun isMissing(context: Context): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.CINNAMON_BUN &&
            ContextCompat.checkSelfPermission(context, NAME) != PackageManager.PERMISSION_GRANTED

    /** Why the server can't be reached, when it is this permission. Looks the server up: not on the main thread. */
    fun blockedMessage(context: Context, serverUrl: String): String? =
        if (isMissing(context) && LocalNetwork.isLocalServer(serverUrl)) BLOCKED_MESSAGE else null
}

/** The gate every screen shares. */
val LocalServerAccessGate = staticCompositionLocalOf<LocalNetworkGate> { error("No LocalServerAccessGate") }

/** Belongs at the root of the UI, so a request survives navigating to another screen. */
@Composable
fun rememberLocalNetworkGate(activity: FragmentActivity): LocalNetworkGate {
    val scope = rememberCoroutineScope()
    val gate = remember {
        LocalNetworkGate(
            scope = scope,
            isMissing = { LocalNetworkPermission.isMissing(activity) },
            wasRefused = {
                ActivityCompat.shouldShowRequestPermissionRationale(activity, LocalNetworkPermission.NAME)
            },
        )
    }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { gate.resume() }
    SideEffect { gate.ask = { launcher.launch(LocalNetworkPermission.NAME) } }
    return gate
}
