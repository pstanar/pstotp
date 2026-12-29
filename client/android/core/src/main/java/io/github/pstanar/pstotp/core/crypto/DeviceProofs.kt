package io.github.pstanar.pstotp.core.crypto

import io.github.pstanar.pstotp.core.model.api.DeviceChallenge
import io.github.pstanar.pstotp.core.model.api.DeviceProof
import java.security.KeyPair
import java.util.Base64

/**
 * Proves to the server that this device holds the private half of its key, for one session only. Matches the web
 * client's computeDeviceProof().
 */
object DeviceProofs {

    const val LOGIN = "login"
    const val PASSKEY = "passkey"
    const val RECOVERY = "recovery"

    private const val VERSION = 1

    // Must differ from the context of the device envelopes. Otherwise a challenge with the public key of a stored
    // envelope would make this device compute the key of that envelope.
    private const val CONTEXT = "device-proof-v1"

    fun compute(keyPair: KeyPair, challenge: DeviceChallenge, purpose: String, sessionId: String): DeviceProof {
        check(challenge.version == VERSION) { "This server needs a newer version of the app." }

        val serverPublic = Base64.getDecoder().decode(challenge.publicKey)
        val key = Ecdh.deriveKey(keyPair.private, Ecdh.importPublicKey(serverPublic), CONTEXT)
        val message = purpose.toByteArray(Charsets.US_ASCII) + 0 + GuidBytes.guidToBytes(sessionId) +
            serverPublic + Ecdh.exportPublicKey(keyPair.public)
        return DeviceProof(VERSION, Base64.getEncoder().encodeToString(Hkdf.hmacSha256(key, message)))
    }
}
