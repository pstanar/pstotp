using PsTotp.Server.Application.DTOs;

namespace PsTotp.Server.Api.EndPoints;

/// <summary>
/// Shape check for the password and recovery envelopes a client sends: AES-GCM output, nonce and ciphertext
/// in base64. Without it a malformed value throws deep inside <see cref="EnvelopeHelper"/> (a 500, after a
/// step-up proof was already consumed), and a nonce of the wrong length is stored as a silently corrupted
/// envelope, because <see cref="EnvelopeHelper.FromBytes"/> assumes the first 12 bytes are the nonce.
/// </summary>
internal static class EnvelopeGuard
{
    private const int NonceBytes = 12;
    private const int GcmTagBytes = 16;
    private const int MaxCiphertextBytes = 1024; // the real ones wrap a 32-byte key: 48 bytes

    /// <summary>Returns a 400 response when <paramref name="envelope"/> is missing or malformed, otherwise null.</summary>
    public static IResult? Check(EnvelopeDto? envelope, string name) =>
        envelope is not null && IsWellFormed(envelope.Nonce, envelope.Ciphertext)
            ? null
            : Results.BadRequest(new { Error = $"{name} is missing or malformed" });

    /// <summary>For a device envelope, whose size the server doesn't prescribe: only that both halves are base64.</summary>
    public static IResult? CheckEncodingOnly(EnvelopeDto? envelope, string name) =>
        Base64Guard.Check(envelope?.Ciphertext, name) ?? Base64Guard.Check(envelope?.Nonce, name);

    /// <summary>
    /// Checks the recovery envelope carried by a <see cref="RecoveryDto"/>, and the code hashes and salt, which are
    /// stored as sent and decoded when a code is redeemed.
    /// </summary>
    public static IResult? Check(RecoveryDto? recovery)
    {
        if (recovery is null || !IsWellFormed(recovery.RecoveryEnvelopeNonce, recovery.RecoveryEnvelopeCiphertext))
            return Results.BadRequest(new { Error = "Recovery envelope is missing or malformed" });

        var saltIsFine = string.IsNullOrEmpty(recovery.RecoveryCodeSalt) || Base64Guard.IsValid(recovery.RecoveryCodeSalt);
        return saltIsFine && recovery.RecoveryCodeHashes?.All(Base64Guard.IsValid) == true
            ? null
            : Results.BadRequest(new { Error = "Recovery codes are missing or malformed" });
    }

    private static bool IsWellFormed(string? nonceBase64, string? ciphertextBase64)
    {
        if (string.IsNullOrEmpty(nonceBase64) || string.IsNullOrEmpty(ciphertextBase64))
            return false;

        Span<byte> nonce = stackalloc byte[NonceBytes + 4];
        if (!Convert.TryFromBase64String(nonceBase64, nonce, out var nonceLength) || nonceLength != NonceBytes)
            return false;

        var ciphertext = new byte[MaxCiphertextBytes + 4];
        return Convert.TryFromBase64String(ciphertextBase64, ciphertext, out var ciphertextLength)
            && ciphertextLength is >= GcmTagBytes and <= MaxCiphertextBytes;
    }
}
