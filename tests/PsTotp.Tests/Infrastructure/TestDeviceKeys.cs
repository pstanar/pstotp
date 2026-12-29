using System.Collections.Concurrent;
using System.Security.Cryptography;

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

    /// <summary>The key pair behind a public key from <see cref="New"/>.</summary>
    public static ECDiffieHellman Get(string publicKey) => Keys[publicKey];
}
