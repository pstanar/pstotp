package io.github.pstanar.pstotp.core.api

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import io.github.pstanar.pstotp.core.model.api.RefreshResponse
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import org.json.JSONException
import org.json.JSONObject
import java.io.IOException
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLException

/** The server's wording for the refusal of an account whose password reset is forced. */
private const val PASSWORD_RESET_REQUIRED = "Password reset required"

/**
 * HTTP client wrapping OkHttp with Bearer token management.
 *
 * - Injects Authorization header on authenticated requests
 * - On 401: acquires mutex, refreshes tokens, retries original request
 * - On refresh failure: throws SessionExpiredException
 */
class ApiClient private constructor(baseUrl: String, private val client: OkHttpClient) {

    constructor(baseUrl: String) : this(
        baseUrl,
        OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .writeTimeout(30, TimeUnit.SECONDS)
            .build(),
    )

    /**
     * A client without tokens for the requests that come before a session. This one's session, which may be on another
     * server, stays as it is.
     */
    fun withoutSession(baseUrl: String): ApiClient =
        ApiClient(baseUrl, client).also { it.unreachableHint = unreachableHint }

    /**
     * Base URL without trailing slash (e.g., "https://totp.example.com/api"). Changing it drops the tokens: they belong
     * to the server that issued them, and must not be sent to another one.
     */
    var baseUrl: String = baseUrl.trimEnd('/')
        set(value) {
            val url = value.trimEnd('/')
            if (url != field) clearTokens()
            field = url
        }

    var accessToken: String? = null
    var refreshToken: String? = null

    /** Called after token refresh so callers can persist new tokens to SecureStore. */
    var onTokensRefreshed: ((access: String, refresh: String) -> Unit)? = null

    /** Explains why the server at this URL can't be reached, when the app knows. Called on a background thread. */
    var unreachableHint: ((baseUrl: String) -> String?)? = null

    private val refreshMutex = Mutex()

    private val _passwordResetRequired = MutableStateFlow(false)

    /** An administrator requires a new password: until there is one, the server refuses the account's data. */
    val passwordResetRequired: StateFlow<Boolean> = _passwordResetRequired.asStateFlow()

    fun requirePasswordReset() {
        _passwordResetRequired.value = true
    }

    fun passwordResetDone() {
        _passwordResetRequired.value = false
    }

    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()

    @Synchronized
    fun setTokens(access: String?, refresh: String?) {
        accessToken = access
        refreshToken = refresh
    }

    /**
     * Takes over and stores the tokens that a refresh with [used] gave. One step, so that an account the app moves to
     * meanwhile can't have its tokens replaced, neither here nor in storage.
     *
     * @return false, with nothing changed, if [used] is no longer the token in use.
     */
    @Synchronized
    private fun takeRefreshed(used: String, response: RefreshResponse): Boolean {
        if (refreshToken != used) return false
        setTokens(response.accessToken, response.refreshToken)
        if (response.accessToken != null && response.refreshToken != null) {
            try {
                onTokensRefreshed?.invoke(response.accessToken, response.refreshToken)
            } catch (_: Exception) {
                // The server has already rotated the refresh token, so the copy in storage is now
                // revoked. If the new one cannot be stored, the next launch would find a dead session
                // anyway: end it now, clearly, rather than leave a revoked token behind.
                clearTokens()
                throw SessionExpiredException()
            }
        }
        return true
    }

    /** @return false, with nothing changed, if [refused] is no longer the token in use. */
    @Synchronized
    private fun endSession(refused: String): Boolean {
        if (refreshToken != refused) return false
        clearTokens()
        return true
    }

    @Synchronized
    fun clearTokens() {
        accessToken = null
        refreshToken = null
        passwordResetDone()
    }

    fun hasTokens(): Boolean = accessToken != null && refreshToken != null

    // --- HTTP methods ---

    suspend fun <T> get(endpoint: String, parser: (JSONObject) -> T): T =
        executeWithAuth("GET", endpoint, body = null, parser = parser)

    suspend fun <T> post(endpoint: String, body: JSONObject?, parser: (JSONObject) -> T): T =
        executeWithAuth("POST", endpoint, body, parser)

    suspend fun <T> put(endpoint: String, body: JSONObject?, parser: (JSONObject) -> T): T =
        executeWithAuth("PUT", endpoint, body, parser)

    suspend fun delete(endpoint: String) {
        executeWithAuth<Unit>("DELETE", endpoint, body = null) { }
    }

    /** POST without auth (for login challenge, register, etc.). */
    suspend fun <T> postPublic(endpoint: String, body: JSONObject?, parser: (JSONObject) -> T): T =
        execute("POST", endpoint, body, addAuth = false, parser = parser)

    // --- Internal ---

    private suspend fun <T> executeWithAuth(
        method: String,
        endpoint: String,
        body: JSONObject?,
        parser: (JSONObject) -> T,
    ): T {
        return try {
            execute(method, endpoint, body, addAuth = true, parser = parser)
        } catch (e: ApiException) {
            if (e.statusCode == 401) {
                refreshTokens()
                execute(method, endpoint, body, addAuth = true, parser = parser)
            } else {
                throw e
            }
        }
    }

    private suspend fun refreshTokens() {
        refreshMutex.withLock {
            val rt = refreshToken ?: throw SessionExpiredException()
            val refreshBody = JSONObject().put("refreshToken", rt)
            try {
                val response = execute("POST", "/auth/refresh", refreshBody, addAuth = false) {
                    RefreshResponse.fromJson(it)
                }
                if (!takeRefreshed(rt, response)) throw ApiException(401, "The session has changed. Please try again.")
            } catch (e: CancellationException) {
                throw e
            } catch (e: SessionExpiredException) {
                throw e
            } catch (e: Exception) {
                // Only a refusal of the refresh token ends the session (see RefreshPolicy). An unreachable server,
                // a 5xx from a proxy or a 429 says nothing about the token: surface it and let the caller retry.
                if (RefreshPolicy.endsSession(e) && endSession(rt)) throw SessionExpiredException()
                throw e
            }
        }
    }

    private suspend fun <T> execute(
        method: String,
        endpoint: String,
        body: JSONObject?,
        addAuth: Boolean,
        parser: (JSONObject) -> T,
    ): T = withContext(Dispatchers.IO) {
        val url = "$baseUrl$endpoint"

        val requestBody = body?.toString()?.toRequestBody(jsonMediaType)

        val request = Request.Builder()
            .url(url)
            .apply {
                when (method) {
                    "GET" -> get()
                    "POST" -> post(requestBody ?: "".toRequestBody(jsonMediaType))
                    "PUT" -> put(requestBody ?: "".toRequestBody(jsonMediaType))
                    "DELETE" -> delete(requestBody)
                }
                if (addAuth) {
                    accessToken?.let { header("Authorization", "Bearer $it") }
                }
            }
            .build()

        val response = try {
            client.newCall(request).execute()
        } catch (e: IOException) {
            throw NetworkException(networkMessage(e), e)
        }
        val responseBody = response.body.string()

        if (!response.isSuccessful) {
            val message = errorMessage(response, responseBody)
            if (response.code == 403 && message == PASSWORD_RESET_REQUIRED) requirePasswordReset()
            when (response.code) {
                401 -> throw ApiException(401, message)
                409 -> throw ConflictException(message, currentVersion(responseBody))
                else -> throw ApiException(response.code, message)
            }
        }

        if (responseBody.isNullOrBlank()) {
            parser(JSONObject())
        } else {
            parser(jsonAnswer(responseBody))
        }
    }

    private fun jsonAnswer(body: String): JSONObject = try {
        JSONObject(body)
    } catch (e: JSONException) {
        throw NetworkException("This doesn't look like a PsTotp server. Check the server URL.", e)
    }

    private fun currentVersion(body: String): Int? = try {
        JSONObject(body).getInt("currentVersion")
    } catch (_: JSONException) {
        null
    }

    private fun errorMessage(response: Response, body: String?): String =
        buildErrorMessage(response.code, response.body.contentType()?.subtype, body)

    /** A TLS failure means the server was reached, so the hint doesn't apply to it. */
    internal fun networkMessage(e: IOException): String =
        (if (e is SSLException) null else unreachableHint?.invoke(baseUrl)) ?: friendlyNetworkMessage(e)

    private fun friendlyNetworkMessage(e: IOException): String = when (e) {
        is UnknownHostException -> "Server not found. Check the URL and your connection."
        is SocketTimeoutException -> "Server did not respond in time."
        is ConnectException -> "Could not reach the server."
        is SSLException -> "Secure connection failed (TLS/certificate issue)."
        else -> e.message?.takeIf { it.isNotBlank() } ?: "Network error"
    }
}

/**
 * Build a user-facing error message for a non-success response. Parses the
 * JSON `detail` or `error` field when the body is JSON; otherwise produces a status-
 * code-based message. Never returns raw body text — prevents reverse-proxy
 * HTML error pages from leaking into the UI. Top-level so it's unit-testable
 * without spinning up OkHttp.
 */
internal fun buildErrorMessage(statusCode: Int, contentTypeSubtype: String?, body: String?): String {
    val looksLikeJson = contentTypeSubtype?.contains("json", ignoreCase = true) == true ||
        body?.trimStart()?.startsWith("{") == true
    if (looksLikeJson && !body.isNullOrBlank()) {
        runCatching {
            val json = JSONObject(body)
            for (field in listOf("detail", "error")) {
                val value = json.optString(field)
                if (value.isNotBlank()) return value
            }
        }
    }
    return when (statusCode) {
        400 -> "Bad request (HTTP 400)"
        403 -> "Access denied (HTTP 403)"
        404 -> "Not found (HTTP 404)"
        500 -> "Server error (HTTP 500)"
        502, 503 -> "Service unavailable (HTTP $statusCode)"
        504 -> "Server did not respond in time (HTTP 504)"
        else -> "Server returned HTTP $statusCode"
    }
}
