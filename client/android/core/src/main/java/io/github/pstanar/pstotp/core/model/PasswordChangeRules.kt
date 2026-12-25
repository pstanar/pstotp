package io.github.pstanar.pstotp.core.model

private const val MIN_PASSWORD_LENGTH = 8

/**
 * What is wrong with a password change as typed, or null. [mustDiffer] is set while a reset is forced: the server
 * only sees verifiers, so refusing the current password again is up to the client.
 */
fun passwordChangeProblem(current: String, new: String, confirm: String, mustDiffer: Boolean): String? = when {
    new != confirm -> "Passwords do not match"
    new.length < MIN_PASSWORD_LENGTH -> "Password must be at least $MIN_PASSWORD_LENGTH characters"
    mustDiffer && new == current -> "The new password must be different from the current one"
    else -> null
}
