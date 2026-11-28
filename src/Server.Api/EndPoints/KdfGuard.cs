using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Application.DTOs;

namespace PsTotp.Server.Api.EndPoints;

internal static class KdfGuard
{
    /// <summary>Returns a 400 response for out-of-range client-supplied KDF parameters, otherwise null.</summary>
    public static IResult? Check(KdfConfigDto? kdf) =>
        KdfConfigValidator.Validate(kdf) is { } error ? Results.BadRequest(new { Error = error }) : null;
}
