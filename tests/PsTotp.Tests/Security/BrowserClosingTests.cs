using System.Net;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Security;

/// <summary>
/// The anonymous tab-close signal stops the server, so only the app's own page in a browser on the same machine may
/// send it. An accepted signal is followed by another request, which cancels the pending shutdown.
/// </summary>
[TestClass]
public class BrowserClosingTests : IntegrationTestBase
{
    protected override Dictionary<string, string?> GetAdditionalConfig() => new()
    {
        ["EnableShutdown"] = "true",
        // Trust the synthetic loopback client of the test host, so X-Forwarded-For can stand in for other clients.
        ["ReverseProxy:KnownProxies:0"] = "127.0.0.1",
    };

    [TestMethod]
    [DataRow("http://localhost", "http://localhost", null)]
    [DataRow("http://127.0.0.1:5000", "http://127.0.0.1:5000", null)]
    [DataRow("http://[::1]:5000", "http://[::1]:5000", null)]
    [DataRow("https://localhost:5001", "https://localhost:5001", null)]
    [DataRow("http://localhost", "http://localhost", "::ffff:127.0.0.1")]
    public async Task Accepts_The_Apps_Own_Page_On_This_Machine(string server, string origin, string? client)
    {
        Assert.AreEqual(HttpStatusCode.OK, await SendClosingAsync(server, origin, client));
    }

    [TestMethod]
    // another device on the network
    [DataRow("http://localhost", "http://localhost", "192.168.1.50")]
    // another website open in a browser on this machine
    [DataRow("http://localhost", "https://evil.example", null)]
    // another application served from this machine
    [DataRow("http://localhost:5000", "http://localhost:3000", null)]
    // a sandboxed or file page, and a script that sends no Origin
    [DataRow("http://localhost", "null", null)]
    [DataRow("http://localhost", null, null)]
    // a name that resolves here: DNS rebinding, or a reverse proxy that doesn't report the client
    [DataRow("http://totp.example", "http://totp.example", null)]
    public async Task Refuses_Everyone_Else(string server, string? origin, string? client)
    {
        Assert.AreEqual(HttpStatusCode.Forbidden, await SendClosingAsync(server, origin, client));
    }

    private async Task<HttpStatusCode> SendClosingAsync(string server, string? origin, string? client)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, $"{server}/api/system/closing");
        if (origin is not null) request.Headers.Add("Origin", origin);
        if (client is not null) request.Headers.Add("X-Forwarded-For", client);
        var response = await Client.SendAsync(request);

        (await Client.GetAsync("/api/health")).EnsureSuccessStatusCode();
        return response.StatusCode;
    }
}
