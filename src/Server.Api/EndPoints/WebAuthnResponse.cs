using System.Text.Json;

namespace PsTotp.Server.Api.EndPoints;

internal static class WebAuthnResponse
{
    /// <summary>The authenticator's answer as the client sent it, or null when it can't be read.</summary>
    public static T? Parse<T>(JsonElement json) where T : class
    {
        if (json.ValueKind != JsonValueKind.Object)
            return null;
        try
        {
            return json.Deserialize<T>();
        }
        catch (Exception ex) when (ex is JsonException or FormatException)
        {
            return null;
        }
    }
}
