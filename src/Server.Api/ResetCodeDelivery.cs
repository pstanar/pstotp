using System.Net;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;

namespace PsTotp.Server.Api;

/// <summary>
/// Decides whether a password-reset code may be put in the response when it can't be emailed. Whoever sees the code
/// can take over the account, so that is only for someone using the server machine itself. Everyone else gets it from
/// the operator, who runs <see cref="ShowResetCodeCommand"/>.
/// </summary>
public static class ResetCodeDelivery
{
    private static readonly string[] ProxyHeaderPrefixes = ["X-Forwarded-", "X-Original-"];
    private static readonly string[] ProxyHeaders = ["Forwarded", "Via", "X-Real-IP"];

    public static bool IsLocalOnly(HttpContext context, IServer server, IConfiguration configuration, bool isDevelopment) =>
        IsLocalOnly(
            context.Connection.RemoteIpAddress,
            context.Request.Host.Value,
            context.Request.Headers,
            server.Features.Get<IServerAddressesFeature>()?.Addresses ?? [],
            AuthConstants.ResolveAllowedOrigins(configuration, isDevelopment));

    /// <summary>
    /// True when the caller is on this machine, no proxy passed the request on, and the server can't be reached from
    /// anywhere else. A reverse proxy on this machine also connects from loopback. One that adds no headers is caught
    /// by <paramref name="allowedOrigins"/>, which has to list its public origin for the web client to work.
    /// <paramref name="requestHost"/> has to be loopback too: with DNS rebinding a website can point its own domain at
    /// this machine and read the response through the user's browser.
    /// </summary>
    public static bool IsLocalOnly(
        IPAddress? remoteAddress, string? requestHost, IHeaderDictionary headers, IEnumerable<string> listenAddresses,
        string allowedOrigins)
    {
        if (remoteAddress is null || !IPAddress.IsLoopback(remoteAddress))
            return false;
        if (headers.Keys.Any(IsProxyHeader))
            return false;

        return AllLoopback([$"http://{requestHost}"])
               && AllLoopback(listenAddresses)
               && AllLoopback(AuthConstants.SplitOrigins(allowedOrigins));
    }

    private static bool IsProxyHeader(string name) =>
        ProxyHeaders.Contains(name, StringComparer.OrdinalIgnoreCase)
        || ProxyHeaderPrefixes.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase));

    /// <summary>False for an empty list. Wildcard hosts such as <c>http://*:5000</c> don't parse, so they count as public.</summary>
    private static bool AllLoopback(IEnumerable<string> urls)
    {
        var list = urls.ToList();
        return list.Count > 0 && list.All(u => Uri.TryCreate(u, UriKind.Absolute, out var uri) && uri.IsLoopback);
    }
}
