using System.Security.Cryptography;

namespace PsTotp.Server.Application.Crypto;

/// <summary>The public key a device is known by: an uncompressed P-256 point (0x04, X, Y) in base64.</summary>
public static class DeviceKey
{
    private const int CoordinateBytes = 32;
    private const int PointBytes = 1 + 2 * CoordinateBytes;

    /// <summary>Decodes a device key. False unless it is a point on the curve.</summary>
    public static bool TryDecode(string? base64, out byte[] point)
    {
        point = [];
        var buffer = new byte[PointBytes + 1];
        if (base64 is null || !Convert.TryFromBase64String(base64, buffer, out var length)
            || length != PointBytes || buffer[0] != 0x04)
            return false;

        try
        {
            using var _ = Import(buffer.AsSpan(0, PointBytes));
        }
        // Off the curve; Windows reports that as an unsupported platform.
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException)
        {
            return false;
        }
        point = buffer[..PointBytes];
        return true;
    }

    /// <summary>SHA-256 of the key in hex, the same for every way to write it; null for anything that isn't a key.</summary>
    public static string? Hash(string? base64) =>
        TryDecode(base64, out var point) ? Convert.ToHexStringLower(SHA256.HashData(point)) : null;

    /// <summary>The public half of a key, as a device sends it.</summary>
    internal static byte[] Point(ECDiffieHellman key)
    {
        var q = key.ExportParameters(includePrivateParameters: false).Q;
        return [0x04, .. q.X!, .. q.Y!];
    }

    internal static ECDiffieHellman Import(ReadOnlySpan<byte> point) => ECDiffieHellman.Create(new ECParameters
    {
        Curve = ECCurve.NamedCurves.nistP256,
        Q = new ECPoint
        {
            X = point.Slice(1, CoordinateBytes).ToArray(),
            Y = point.Slice(1 + CoordinateBytes, CoordinateBytes).ToArray(),
        },
    });
}
