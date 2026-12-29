using System.Security.Cryptography;
using System.Text;
using PsTotp.Server.Application.DTOs;

namespace PsTotp.Server.Application.Crypto;

/// <summary>
/// Lets a device prove that it holds the private half of its key. The server makes a key pair for each session and sends
/// the public half; both sides derive the same HMAC key from their own private key and the other's public one.
/// </summary>
public static class DeviceProof
{
    public const string Login = "login";
    public const string Passkey = "passkey";
    public const string PasswordReset = "password-reset";
    public const string Recovery = "recovery";

    private const int Version = 1;
    private const int ProofBytes = 32;

    // Must differ from the context of the device envelopes. Otherwise a challenge with the public key of a stored envelope
    // would make the device compute the key of that envelope.
    private static readonly byte[] Context = "device-proof-v1"u8.ToArray();

    /// <summary>Makes the server's key for one session, in PKCS#8.</summary>
    public static byte[] NewKey()
    {
        using var key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        return key.ExportPkcs8PrivateKey();
    }

    /// <summary>What the device is sent for a key from <see cref="NewKey"/>.</summary>
    public static DeviceChallengeDto Challenge(byte[] serverKey)
    {
        using var key = Import(serverKey);
        return new DeviceChallengeDto(Version, Convert.ToBase64String(DeviceKey.Point(key)));
    }

    /// <summary>The proof, from either side: <paramref name="own"/> is one key and <paramref name="otherPoint"/> the other.</summary>
    public static byte[] Compute(
        ECDiffieHellman own, byte[] otherPoint, string purpose, Guid sessionId, byte[] serverPoint, byte[] devicePoint)
    {
        using var other = DeviceKey.Import(otherPoint);
        using var otherPublic = other.PublicKey;
        var shared = own.DeriveRawSecretAgreement(otherPublic);
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, 32, info: Context);
        byte[] message = [.. Encoding.ASCII.GetBytes(purpose), 0, .. sessionId.ToByteArray(), .. serverPoint, .. devicePoint];
        return HMACSHA256.HashData(key, message);
    }

    /// <summary>False for a proof that doesn't match, and for anything missing or malformed.</summary>
    public static bool IsValid(byte[]? serverKey, string? devicePublicKey, string purpose, Guid sessionId, DeviceProofDto? proof)
    {
        if (serverKey is null || proof is not { Version: Version, Proof: not null } || !DeviceKey.TryDecode(devicePublicKey, out var devicePoint))
            return false;

        var given = new byte[ProofBytes + 1];
        if (!Convert.TryFromBase64String(proof.Proof, given, out var length) || length != ProofBytes)
            return false;

        using var own = Import(serverKey);
        var expected = Compute(own, devicePoint, purpose, sessionId, DeviceKey.Point(own), devicePoint);
        return CryptographicOperations.FixedTimeEquals(expected, given.AsSpan(0, ProofBytes));
    }

    private static ECDiffieHellman Import(byte[] serverKey)
    {
        var key = ECDiffieHellman.Create();
        key.ImportPkcs8PrivateKey(serverKey, out _);
        return key;
    }
}
