using System.Collections.Concurrent;
using System.Security.Cryptography;
using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Application.DTOs;

namespace PsTotp.Tests.Infrastructure;

/// <summary>Real P-256 keys for test devices. The private halves are kept, so that a test can act as the device.</summary>
internal static class TestDeviceKeys
{
    private static readonly ConcurrentDictionary<string, ECDiffieHellman> Keys = new();

    /// <summary>Makes a device key and returns its public half, as a client sends it.</summary>
    public static string New()
    {
        var key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var q = key.ExportParameters(includePrivateParameters: false).Q;
        var publicKey = Convert.ToBase64String([0x04, .. q.X!, .. q.Y!]);
        Keys[publicKey] = key;
        return publicKey;
    }

    /// <summary>The device's answer to a challenge; null without one.</summary>
    public static DeviceProofDto? Prove(string publicKey, DeviceChallengeDto? challenge, string purpose, Guid sessionId)
    {
        if (challenge is null) return null;
        var server = Convert.FromBase64String(challenge.PublicKey);
        return new DeviceProofDto(1, Convert.ToBase64String(DeviceProof.Compute(
            Get(publicKey), server, purpose, sessionId, server, Convert.FromBase64String(publicKey))));
    }

    /// <summary>Well-formed, but no key gives it.</summary>
    public static readonly DeviceProofDto WrongProof = new(1, Convert.ToBase64String(new byte[32]));

    /// <summary>The key pair behind a public key from <see cref="New"/>.</summary>
    public static ECDiffieHellman Get(string publicKey) => Keys[publicKey];
}
