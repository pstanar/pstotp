using System.Text.Json;
using PsTotp.Server.Application.DTOs;

namespace PsTotp.Server.Application.Crypto;

/// <summary>
/// Bounds for client-supplied password KDF parameters. The floors match what the clients enforce
/// when they receive parameters from a server; the ceilings stop an absurd value from turning
/// every login into a memory/CPU denial of service.
/// </summary>
public static class KdfConfigValidator
{
    private const int MinMemoryMb = 32;
    private const int MaxMemoryMb = 256;
    private const int MinIterations = 2;
    private const int MaxIterations = 10;
    private const int MinParallelism = 1;
    private const int MaxParallelism = 16;
    private const int MinSaltBytes = 16;
    private const int MaxSaltBytes = 64;

    /// <summary>
    /// Validates a KDF config as it is stored on a user (the JSON of a <see cref="KdfConfigDto"/>). Unreadable JSON
    /// is reported like any other unacceptable value.
    /// </summary>
    public static string? ValidateStored(string json)
    {
        KdfConfigDto? kdf;
        try
        {
            kdf = JsonSerializer.Deserialize<KdfConfigDto>(json);
        }
        catch (JsonException)
        {
            kdf = null;
        }
        return Validate(kdf);
    }

    /// <summary>Returns null when the parameters are acceptable, otherwise a message for the client.</summary>
    public static string? Validate(KdfConfigDto? kdf)
    {
        if (kdf is null) return "KDF parameters are required";
        if (!string.Equals(kdf.Algorithm, "argon2id", StringComparison.Ordinal))
            return "KDF algorithm must be argon2id";
        if (kdf.MemoryMb is < MinMemoryMb or > MaxMemoryMb)
            return $"KDF memory must be between {MinMemoryMb} and {MaxMemoryMb} MB";
        if (kdf.Iterations is < MinIterations or > MaxIterations)
            return $"KDF iterations must be between {MinIterations} and {MaxIterations}";
        if (kdf.Parallelism is < MinParallelism or > MaxParallelism)
            return $"KDF parallelism must be between {MinParallelism} and {MaxParallelism}";

        Span<byte> buffer = stackalloc byte[MaxSaltBytes + 4];
        if (string.IsNullOrEmpty(kdf.Salt)
            || !Convert.TryFromBase64String(kdf.Salt, buffer, out var written)
            || written is < MinSaltBytes or > MaxSaltBytes)
            return $"KDF salt must be base64 of {MinSaltBytes}-{MaxSaltBytes} bytes";

        return null;
    }
}
