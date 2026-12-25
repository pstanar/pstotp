package io.github.pstanar.pstotp.core.util

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Asks for the local network permission before something contacts a server that needs it. The action runs whatever the
 * answer is: the address check can be wrong (a VPN), and a real block is explained by the failure message.
 *
 * Used from one thread, the one [scope] runs on.
 */
class LocalNetworkGate(
    private val scope: CoroutineScope,
    private val isMissing: () -> Boolean,
    private val wasRefused: () -> Boolean,
    private val lookupLimitMs: Long = 3_000,
    private val isLocal: (serverUrl: String) -> Boolean = { LocalNetwork.isLocalServer(it) },
) {
    /** Shows the system's question; [resume] is called with the answer. */
    var ask: () -> Unit = {}

    private var waiting: (() -> Unit)? = null
    private var lookup: Job? = null

    /**
     * While an action waits, a newer one from the user replaces it, so a tap is never ignored and a double tap runs once.
     *
     * @param automatic not started by the user: someone who has said no isn't asked again for it, and it never replaces
     * a waiting action.
     */
    fun run(serverUrl: String, automatic: Boolean = false, action: () -> Unit) {
        if (!isMissing() || (automatic && wasRefused())) {
            action()
            return
        }
        if (automatic && waiting != null) return
        waiting = action
        lookup?.cancel()
        lookup = scope.launch {
            // Its own coroutine: a blocking lookup can't be cancelled, only left behind.
            val local = scope.async(Dispatchers.IO) { isLocal(serverUrl) }
            if (withTimeoutOrNull(lookupLimitMs) { local.await() } == true) ask() else resume()
        }
    }

    fun resume() {
        val action = waiting
        waiting = null
        action?.invoke()
    }
}
