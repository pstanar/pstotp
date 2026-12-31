using System.Net;
using Microsoft.Extensions.Configuration;
using PsTotp.Server.Api;

namespace PsTotp.Tests.Api;

[TestClass]
public class ForwardedHeadersTests
{
    [TestMethod]
    public void Range_Is_Trusted()
    {
        var options = For("172.16.0.0/12", "10.0.0.1");

        Assert.IsTrue(options.KnownIPNetworks.Any(n => n.Contains(IPAddress.Parse("172.18.0.1"))));
        CollectionAssert.AreEqual(new[] { IPAddress.Parse("10.0.0.1") }, options.KnownProxies.ToArray());
    }

    [TestMethod]
    public void Loopback_Is_Trusted_When_Nothing_Usable_Is_Listed()
    {
        var options = For("not-an-address");

        CollectionAssert.AreEqual(new[] { IPAddress.Loopback, IPAddress.IPv6Loopback }, options.KnownProxies.ToArray());
        Assert.IsEmpty(options.KnownIPNetworks);
    }

    private static Microsoft.AspNetCore.Builder.ForwardedHeadersOptions For(params string[] proxies) =>
        App.ForwardedHeadersFor(new ConfigurationBuilder()
            .AddInMemoryCollection(proxies.Select((p, i) => KeyValuePair.Create($"ReverseProxy:KnownProxies:{i}", (string?)p)))
            .Build(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance);
}
