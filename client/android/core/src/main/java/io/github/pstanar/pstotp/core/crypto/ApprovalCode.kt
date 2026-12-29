package io.github.pstanar.pstotp.core.crypto

import java.security.MessageDigest
import java.text.Normalizer
import java.util.Base64
import java.util.Locale

/**
 * The code a device shows while it waits for approval, for its key and the account. Whoever approves it enters the code,
 * and their client compares it with the key the server sent. It is slow to compute, so that a server can't find another
 * key with the same code. Matches the web client's approval-code.ts.
 */
object ApprovalCode {
    private const val CONTEXT = "device-approval-code-v1"
    private const val LENGTH = 8

    /** Crockford's base32: no I, L, O or U. */
    private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

    /**
     * @param typedEmail what the user typed on this device. Never use an email or an ID that the server sent: a server
     *   that can choose both would find two inputs with the same code much faster.
     */
    suspend fun compute(typedEmail: String, devicePublicKey: String): String {
        // Decoded and encoded again, so that only the bytes of the key count
        val key = Base64.getEncoder().encodeToString(Base64.getDecoder().decode(devicePublicKey))
        return encode(Argon2.hash(key, saltFor(typedEmail)))
    }

    fun saltFor(typedEmail: String): ByteArray {
        val email = typedEmail.trim().lowercase(Locale.ROOT)
        val input = CONTEXT.toByteArray() + 0 + email.toByteArray()
        return MessageDigest.getInstance("SHA-256").digest(input).copyOf(16)
    }

    fun encode(hash: ByteArray): String {
        val bits = hash.take(5).fold(0L) { acc, byte -> (acc shl 8) or (byte.toLong() and 0xff) }
        return (LENGTH - 1 downTo 0).map { ALPHABET[((bits shr (it * 5)) and 31).toInt()] }.joinToString("")
    }

    fun format(code: String): String = "${code.take(4)}-${code.drop(4)}"

    /**
     * Whether a device's [name] gives its code. Whoever makes a request chooses the name, and could have the user copy the
     * code from there instead of from their own device. Other characters between those of the code don't hide it.
     */
    fun isIn(name: String, code: String): Boolean =
        normalize(Normalizer.normalize(name, Normalizer.Form.NFKC)).filter { it in '0'..'9' || it in 'A'..'Z' }.contains(code)

    /** Undoes what people change when they copy a code by hand. */
    fun normalize(input: String): String = input.uppercase(Locale.ROOT).filterNot { it.isWhitespace() || it == '-' }
        .replace('O', '0').replace('I', '1').replace('L', '1')
}
