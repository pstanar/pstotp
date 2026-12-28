package io.github.pstanar.pstotp.core.repository

/**
 * Thrown by [VaultRepository.readVault] when the vault key opens none of the
 * stored entries (see [isVaultKeyMismatch]), so it is almost certainly not
 * the one they were encrypted with. Surfacing it as an exception prevents
 * the UI from silently presenting an empty vault.
 */
class VaultKeyMismatchException(val failed: Int, val total: Int) :
    RuntimeException("Vault key mismatch: $failed of $total entries failed to decrypt")
