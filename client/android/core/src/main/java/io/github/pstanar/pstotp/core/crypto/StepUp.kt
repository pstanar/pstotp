package io.github.pstanar.pstotp.core.crypto

import io.github.pstanar.pstotp.core.model.api.Envelope
import org.json.JSONObject
import java.util.Base64

/**
 * The step-up proof the server demands for password change, recovery-code regeneration and recovery
 * redemption: the answer to a fresh login challenge, `{ loginSessionId, clientProof }`. The server verifies
 * it (and consumes the challenge) in the request that carries it.
 */
object StepUpProof {
    /**
     * @param authKey the password's key under the server's KDF parameters
     * @param nonceBase64 the challenge's nonce
     * @param loginSessionId the challenge's login session id
     */
    fun build(authKey: ByteArray, nonceBase64: String, loginSessionId: String): JSONObject {
        val proof = ClientProof.compute(
            KeyDerivation.deriveVerifier(authKey), Base64.getDecoder().decode(nonceBase64), loginSessionId,
        )
        return JSONObject()
            .put("loginSessionId", loginSessionId)
            .put("clientProof", Base64.getEncoder().encodeToString(proof))
    }
}

/**
 * The vault key wrapped for account recovery: encrypted under a key derived from the password's `authKey`,
 * which recovery re-derives after proving the password. It has to be rebuilt whenever the password (and so
 * the `authKey`) changes, or recovery can no longer open it.
 */
object RecoveryEnvelope {
    fun build(authKey: ByteArray, vaultKey: ByteArray): Envelope =
        EnvelopeHelper.encrypt(KeyDerivation.deriveRecoveryUnlockKey(authKey), vaultKey)
}
