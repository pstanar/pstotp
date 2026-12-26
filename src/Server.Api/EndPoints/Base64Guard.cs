namespace PsTotp.Server.Api.EndPoints;

/// <summary>
/// Checks values a client sends as base64. Without it a malformed one is an unhandled error where it is decoded, which
/// for a stored value can be long afterwards.
/// </summary>
internal static class Base64Guard
{
    public static bool IsValid(string? value) =>
        !string.IsNullOrEmpty(value) && Convert.TryFromBase64String(value, new byte[value.Length], out _);

    /// <summary>Returns a 400 response when <paramref name="value"/> is not base64, otherwise null.</summary>
    public static IResult? Check(string? value, string name) =>
        IsValid(value) ? null : Results.BadRequest(new { Error = $"{name} is missing or malformed" });
}
