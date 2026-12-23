using System.Net;
using PsTotp.Server.Api.EndPoints;

namespace PsTotp.Tests.Security;

/// <summary>Which resolved addresses the icon proxy is willing to connect to.</summary>
[TestClass]
public class IconProxyAddressTests
{
    [TestMethod]
    [DataRow("::")]
    [DataRow("::1")]
    [DataRow("::127.0.0.1")] // IPv4-compatible
    [DataRow("::ffff:127.0.0.1")] // IPv4-mapped
    [DataRow("::ffff:10.0.0.1")]
    [DataRow("64:ff9b::7f00:1")] // NAT64
    [DataRow("64:ff9b:1::a00:1")]
    [DataRow("100::1")] // discard only
    [DataRow("2001::1")] // Teredo
    [DataRow("2001:db8::1")] // documentation
    [DataRow("2002:7f00:1::")] // 6to4
    [DataRow("3fff::1")] // documentation
    [DataRow("fc00::1")]
    [DataRow("fe80::1")]
    [DataRow("fec0::1")]
    [DataRow("ff02::1")]
    [DataRow("0.0.0.0")]
    [DataRow("10.0.0.1")]
    [DataRow("127.0.0.1")]
    [DataRow("169.254.169.254")]
    [DataRow("192.0.2.1")] // documentation
    [DataRow("192.88.99.1")] // 6to4 relay
    [DataRow("192.168.1.1")]
    [DataRow("198.51.100.1")] // documentation
    [DataRow("203.0.113.1")] // documentation
    [DataRow("255.255.255.255")]
    public void Refuses(string address) => Assert.IsFalse(IconProxyEndpoints.IsPublicIp(IPAddress.Parse(address)));

    [TestMethod]
    [DataRow("1.1.1.1")]
    [DataRow("93.184.216.34")]
    [DataRow("::ffff:1.1.1.1")]
    [DataRow("2001:4860:4860::8888")]
    [DataRow("2606:4700:4700::1111")]
    [DataRow("2a00:1450:4001:800::200e")]
    public void Allows(string address) => Assert.IsTrue(IconProxyEndpoints.IsPublicIp(IPAddress.Parse(address)));
}
