using PsTotp.Server.Application.DTOs;

namespace PsTotp.Server.Api.EndPoints;

/// <summary>Limits what a client that hasn't signed in can have stored: an email and a description of its device.</summary>
internal static class SignInGuard
{
    private const int MaxEmailLength = 254; // RFC 5321
    private const int MaxTextLength = 200;
    private const int MaxPublicKeyLength = 4096; // a P-256 key is about 100; leaves room for a post-quantum one

    /// <summary>Returns a 400 response for a missing or oversized email, otherwise null.</summary>
    public static IResult? CheckEmail(string? email) =>
        email is { Length: > 0 and <= MaxEmailLength } ? null : Results.BadRequest(new { Error = "Email is missing or too long" });

    /// <summary>Returns a 400 response when the device is missing or a field is oversized, otherwise null.</summary>
    public static IResult? CheckDevice(DeviceDto? device) =>
        device is
        {
            DeviceName.Length: <= MaxTextLength,
            Platform.Length: <= MaxTextLength,
            ClientType.Length: <= MaxTextLength,
        } && (device.DevicePublicKey?.Length ?? 0) <= MaxPublicKeyLength
            ? null
            : Results.BadRequest(new { Error = "Device details are missing or too long" });
}
