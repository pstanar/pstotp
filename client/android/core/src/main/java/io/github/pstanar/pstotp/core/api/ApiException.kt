package io.github.pstanar.pstotp.core.api

/** HTTP error from the server with status code and optional body. */
open class ApiException(
    val statusCode: Int,
    override val message: String,
) : Exception(message)

/** 401 Unauthorized — token expired and refresh failed. */
class SessionExpiredException : ApiException(401, "Session expired — please log in again")

/**
 * True when the server rejected the password proof of a step-up request (password change, recovery-code
 * regeneration): a 401 that is not the client's own "session expired" signal.
 */
fun Throwable.isRejectedPasswordProof(): Boolean = this is ApiException && statusCode == 401 && this !is SessionExpiredException

/** True when the server throttled the request (429): too many failed attempts, try again later. */
fun Throwable.isThrottled(): Boolean = this is ApiException && statusCode == 429

/** 409 Conflict — version mismatch on vault entry upsert. [currentVersion] is the server's version, if it said so. */
class ConflictException(message: String = "Version conflict", val currentVersion: Int? = null) : ApiException(409, message)

/**
 * Network-layer failure (host unreachable, timeout, TLS error, etc.) — no
 * HTTP status code because the server was never reached. Message is already
 * user-friendly.
 */
class NetworkException(message: String, cause: Throwable? = null) : Exception(message, cause)
