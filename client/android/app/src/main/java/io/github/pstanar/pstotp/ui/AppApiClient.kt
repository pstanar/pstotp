package io.github.pstanar.pstotp.ui

import android.app.Application
import io.github.pstanar.pstotp.core.api.ApiClient
import io.github.pstanar.pstotp.core.crypto.SecureStore
import io.github.pstanar.pstotp.util.LocalNetworkPermission

/**
 * The app's one API client. Two open windows of the app are in the same account, so they need the same tokens: with a
 * client each, one would go on using those of an account that the other has left.
 */
internal object AppApiClient {

    @Volatile private var client: ApiClient? = null

    @Synchronized
    fun get(application: Application): ApiClient = client ?: create(application).also { client = it }

    private fun create(application: Application) = ApiClient("").apply {
        onTokensRefreshed = { access, refresh ->
            SecureStore.setAll(
                application,
                mapOf(SecureStore.ACCESS_TOKEN to access, SecureStore.REFRESH_TOKEN to refresh),
            )
        }
        unreachableHint = { url -> LocalNetworkPermission.blockedMessage(application, url) }
    }
}
