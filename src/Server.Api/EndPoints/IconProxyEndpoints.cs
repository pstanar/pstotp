using System.Net;
using System.Net.Sockets;

namespace PsTotp.Server.Api.EndPoints;

/// <summary>
/// Authenticated image-fetch proxy so the web client can retrieve icons from
/// arbitrary URLs without being blocked by browser CORS. Includes SSRF
/// protections: http(s) only, resolves hostnames and rejects any resolution
/// to a private/loopback/link-local/reserved IP, size-limits the response,
/// and requires Content-Type: image/*.
/// </summary>
public static class IconProxyEndpoints
{
    public const string HttpClientName = "icon-proxy";
    private const int MaxResponseBytes = 2 * 1024 * 1024; // 2 MB
    private const int MaxRedirects = 5;

    public static async Task<IResult> ProxyIcon(
        string url,
        IHttpClientFactory httpClientFactory,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(url))
            return Results.BadRequest(new { Error = "url parameter is required" });

        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
            return Results.BadRequest(new { Error = "Invalid URL" });

        var client = httpClientFactory.CreateClient(HttpClientName);

        // Follow redirects manually (auto-redirect is disabled on the client so
        // we can re-validate each hop). Each Uri is validated before the request.
        HttpResponseMessage? response = null;
        try
        {
            for (var hop = 0; hop <= MaxRedirects; hop++)
            {
                var validationError = await ValidateTargetAsync(uri, ct);
                if (validationError is not null)
                    return validationError;

                response?.Dispose();
                response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct);

                if ((int)response.StatusCode is >= 300 and < 400 && response.Headers.Location is not null)
                {
                    if (hop == MaxRedirects)
                        return Results.BadRequest(new { Error = "Too many redirects" });

                    var next = response.Headers.Location.IsAbsoluteUri
                        ? response.Headers.Location
                        : new Uri(uri, response.Headers.Location);
                    uri = next;
                    continue;
                }

                break;
            }

            if (response is null)
                return Results.BadRequest(new { Error = "Fetch failed" });

            if (!response.IsSuccessStatusCode)
                return Results.StatusCode((int)response.StatusCode);

            var contentType = response.Content.Headers.ContentType?.MediaType;
            if (string.IsNullOrEmpty(contentType) ||
                !contentType.StartsWith("image/", StringComparison.OrdinalIgnoreCase))
                return Results.BadRequest(new { Error = "Response is not an image" });

            if (response.Content.Headers.ContentLength is > MaxResponseBytes)
                return Results.BadRequest(new { Error = "Image exceeds size limit" });

            // Stream and enforce the size cap, even if Content-Length was absent/misleading
            await using var source = await response.Content.ReadAsStreamAsync(ct);
            using var ms = new MemoryStream();
            var buffer = new byte[81920];
            var total = 0;
            while (true)
            {
                var read = await source.ReadAsync(buffer, ct);
                if (read == 0) break;
                total += read;
                if (total > MaxResponseBytes)
                    return Results.BadRequest(new { Error = "Image exceeds size limit" });
                await ms.WriteAsync(buffer.AsMemory(0, read), ct);
            }

            return Results.File(ms.ToArray(), contentType);
        }
        catch (TaskCanceledException)
        {
            return Results.BadRequest(new { Error = "Fetch timed out" });
        }
        catch (HttpRequestException)
        {
            return Results.BadRequest(new { Error = "Fetch failed" });
        }
        finally
        {
            response?.Dispose();
        }
    }

    /// <summary>
    /// Validates that the URL is eligible for fetch — http/https scheme and all
    /// resolved IPs are public. Returns null when OK; otherwise an error result.
    /// </summary>
    private static async Task<IResult?> ValidateTargetAsync(Uri target, CancellationToken ct)
    {
        if (target.Scheme != Uri.UriSchemeHttp && target.Scheme != Uri.UriSchemeHttps)
            return Results.BadRequest(new { Error = "Only http/https URLs are supported" });

        // Resolve the hostname and reject if any resolved IP is in a
        // private/loopback/link-local/reserved range. Note there is still a
        // small TOCTOU window against DNS rebinding between check and connect.
        try
        {
            var addresses = await Dns.GetHostAddressesAsync(target.Host, ct);
            if (addresses.Length == 0 || !addresses.All(IsPublicIp))
                return Results.BadRequest(new { Error = "Host is not a valid public address" });
        }
        catch (SocketException)
        {
            return Results.BadRequest(new { Error = "Could not resolve host" });
        }

        return null;
    }

    /// <summary>Returns true if the IP is a publicly routable unicast address.</summary>
    internal static bool IsPublicIp(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();

        return ip.AddressFamily switch
        {
            AddressFamily.InterNetwork => IsPublicIpv4(ip.GetAddressBytes()),
            AddressFamily.InterNetworkV6 => IsPublicIpv6(ip.GetAddressBytes()),
            _ => false,
        };
    }

    private static bool IsPublicIpv4(byte[] b) => !(
        b[0] is 0 or 10 or 127                          // "this network", private, loopback
        || (b[0] == 100 && (b[1] & 0xC0) == 64)         // 100.64.0.0/10     CGNAT
        || (b[0] == 169 && b[1] == 254)                 // 169.254.0.0/16    link-local, cloud metadata
        || (b[0] == 172 && b[1] is >= 16 and < 32)      // 172.16.0.0/12     private
        || (b[0] == 192 && b[1] == 0 && b[2] is 0 or 2) // 192.0.0.0/24 IETF, 192.0.2.0/24 documentation
        || (b[0] == 192 && b[1] == 88 && b[2] == 99)    // 192.88.99.0/24    6to4 relay
        || (b[0] == 192 && b[1] == 168)                 // 192.168.0.0/16    private
        || (b[0] == 198 && (b[1] & 0xFE) == 18)         // 198.18.0.0/15     benchmarking
        || (b[0] == 198 && b[1] == 51 && b[2] == 100)   // 198.51.100.0/24   documentation
        || (b[0] == 203 && b[1] == 0 && b[2] == 113)    // 203.0.113.0/24    documentation
        || b[0] >= 224);                                // multicast and reserved

    /// <summary>
    /// Only global unicast (2000::/3) without its special ranges. Listing what to allow leaves out the forms that
    /// carry an IPv4 address inside them (compatible, NAT64, 6to4, Teredo), which would reach private hosts.
    /// </summary>
    private static bool IsPublicIpv6(byte[] b) =>
        (b[0] & 0xE0) == 0x20
        && !(b[0] == 0x20 && b[1] == 0x01 && (b[2] & 0xFE) == 0)    // 2001::/23      IETF, including Teredo
        && !(b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8) // 2001:db8::/32 documentation
        && !(b[0] == 0x20 && b[1] == 0x02)                          // 2002::/16      6to4
        && !(b[0] == 0x3F && b[1] == 0xFF && (b[2] & 0xF0) == 0);   // 3fff::/20      documentation
}
