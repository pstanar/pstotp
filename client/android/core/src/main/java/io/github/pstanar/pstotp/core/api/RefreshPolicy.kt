package io.github.pstanar.pstotp.core.api

/** What a failed token refresh means for the session. */
object RefreshPolicy {

    /**
     * Whether a failed refresh means the session is over (the tokens are cleared and the user signs in again).
     *
     * Only when the server **refused** the refresh token: 400, 401 or 403. Everything else says nothing about the
     * token: an unreachable server, a 502/503 from a reverse proxy, a 429, a response that cannot be read. Treating
     * those as an expired session forced a sign-in on a passing hiccup; the caller should surface the error and
     * retry later with the same tokens.
     */
    fun endsSession(failure: Throwable): Boolean =
        failure is ApiException && failure.statusCode in REFUSAL_STATUSES

    private val REFUSAL_STATUSES = setOf(400, 401, 403)
}
