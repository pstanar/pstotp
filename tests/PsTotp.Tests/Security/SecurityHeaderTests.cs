using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Security;

/// <summary>The headers that limit what the page holding the vault key can load, and who can frame it.</summary>
[TestClass]
public class SecurityHeaderTests : IntegrationTestBase
{
    [TestMethod]
    [DataRow("/api/health")]
    [DataRow("/api/vault")] // refused: not signed in
    public async Task Responses_Carry_The_Security_Headers(string path)
    {
        var headers = (await Client.GetAsync(path)).Headers;

        var policy = headers.GetValues("Content-Security-Policy").Single()
            .Split(';', StringSplitOptions.TrimEntries);
        CollectionAssert.IsSubsetOf(new[]
        {
            "default-src 'self'", "script-src 'self' 'wasm-unsafe-eval'", "font-src 'self' data:", "object-src 'none'",
            "base-uri 'none'", "frame-ancestors 'none'",
        }, policy);
        Assert.AreEqual("DENY", headers.GetValues("X-Frame-Options").Single());
        Assert.AreEqual("nosniff", headers.GetValues("X-Content-Type-Options").Single());
        Assert.AreEqual("same-origin", headers.GetValues("Referrer-Policy").Single());
    }
}
