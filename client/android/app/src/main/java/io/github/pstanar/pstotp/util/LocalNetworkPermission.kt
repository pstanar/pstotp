package io.github.pstanar.pstotp.util

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import io.github.pstanar.pstotp.core.util.LocalNetwork
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Android 17 blocks the local network for an app without this permission: connections just time out. */
object LocalNetworkPermission {

    /** Only used on Android 17 and later, see [isMissing]. */
    @SuppressLint("InlinedApi")
    const val NAME = Manifest.permission.ACCESS_LOCAL_NETWORK

    const val BLOCKED_MESSAGE = "Could not reach the server on your local network. " +
        "Allow \"Nearby devices\" for PsTotp in Android's app settings, then try again."

    fun isMissing(context: Context): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.CINNAMON_BUN &&
            ContextCompat.checkSelfPermission(context, NAME) !=
            PackageManager.PERMISSION_GRANTED

    /** Why the server can't be reached, when it is this permission. Looks the server up: not on the main thread. */
    fun blockedMessage(context: Context, serverUrl: String): String? =
        if (isMissing(context) && LocalNetwork.isLocalServer(serverUrl)) BLOCKED_MESSAGE else null
}

/**
 * Asks for the local network permission before something contacts a server that needs it. The action runs whatever the
 * answer is: the address check can be wrong (a VPN), and a real block is explained by the failure message.
 */
class LocalNetworkGate(
    private val activity: FragmentActivity,
    private val scope: CoroutineScope,
    private val ask: () -> Unit,
) {
    private var waiting: (() -> Unit)? = null

    /** @param askAgain false for automatic work, so a user who has said no isn't asked at every unlock. */
    fun run(serverUrl: String, askAgain: Boolean = true, action: () -> Unit) {
        if (!LocalNetworkPermission.isMissing(activity) || (!askAgain && alreadyRefused())) {
            action()
            return
        }
        if (waiting != null) return // a second tap while the first is being handled
        waiting = action
        scope.launch {
            val local = withContext(Dispatchers.IO) { LocalNetwork.isLocalServer(serverUrl) }
            if (local) ask() else resume()
        }
    }

    fun resume() {
        val action = waiting
        waiting = null
        action?.invoke()
    }

    private fun alreadyRefused() =
        ActivityCompat.shouldShowRequestPermissionRationale(activity, LocalNetworkPermission.NAME)
}

val LocalNetworkGateProvider = staticCompositionLocalOf<LocalNetworkGate> { error("No LocalNetworkGate") }

/** Belongs at the root of the UI, so a request survives navigating to another screen. */
@Composable
fun rememberLocalNetworkGate(activity: FragmentActivity): LocalNetworkGate {
    val scope = rememberCoroutineScope()
    val holder = remember { arrayOfNulls<LocalNetworkGate>(1) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        holder[0]?.resume()
    }
    return remember {
        LocalNetworkGate(activity, scope) { launcher.launch(LocalNetworkPermission.NAME) }
            .also { holder[0] = it }
    }
}
