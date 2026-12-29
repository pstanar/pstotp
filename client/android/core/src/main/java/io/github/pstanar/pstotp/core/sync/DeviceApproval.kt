package io.github.pstanar.pstotp.core.sync

import io.github.pstanar.pstotp.core.crypto.ApprovalCode
import io.github.pstanar.pstotp.core.crypto.Ecdh
import io.github.pstanar.pstotp.core.model.api.DeviceInfoDto
import io.github.pstanar.pstotp.core.model.api.Envelope
import java.util.Base64

/** Sends the vault key to a device that waits for approval, if the user entered the code that device shows. */
class DeviceApproval(
    private val send: suspend (deviceId: String, approvalRequestId: String, envelope: Envelope) -> Unit,
    private val computeCode: suspend (typedEmail: String, devicePublicKey: String) -> String = ApprovalCode::compute,
) {
    enum class Result { APPROVED, WRONG_CODE, CODE_IN_NAME, LOCKED }

    /**
     * @param device as it was when the user was asked. The code is checked against this key, and the vault key is sealed
     *   to it.
     * @param email the one typed on this device. See [ApprovalCode.compute].
     * @param vaultKey gives a copy, which is wiped here, or null when the vault is locked. Called once the code matched.
     */
    suspend fun approve(device: DeviceInfoDto, email: String, typedCode: String, vaultKey: () -> ByteArray?): Result {
        val publicKey = device.devicePublicKey
        val requestId = device.approvalRequestId
        check(publicKey != null && requestId != null) { "This device can't be approved." }
        val expected = computeCode(email, publicKey)
        if (ApprovalCode.isIn(device.deviceName, expected)) return Result.CODE_IN_NAME
        if (ApprovalCode.normalize(typedCode) != expected) return Result.WRONG_CODE

        val key = vaultKey() ?: return Result.LOCKED
        val sealed = try {
            Ecdh.packDeviceEnvelope(key, Ecdh.importPublicKey(Base64.getDecoder().decode(publicKey)))
        } finally {
            key.fill(0)
        }
        send(device.deviceId, requestId, Envelope(sealed.ciphertext, sealed.nonce))
        return Result.APPROVED
    }
}
