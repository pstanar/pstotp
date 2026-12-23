using System.Net;
using Microsoft.AspNetCore.Http;
using PsTotp.Server.Api;

namespace PsTotp.Tests.Security;

/// <summary>
/// The reset code may be put in the response only when nobody but a user of the server machine can have asked for it.
/// </summary>
[TestClass]
public class ResetCodeDeliveryTests
{
    private const string LocalOrigins = "http://localhost:5000;https://localhost:5001";

    private static bool IsLocalOnly(
        string? remote = "127.0.0.1", string[]? listen = null, string origins = LocalOrigins, string? header = null,
        string? host = "localhost:5000")
    {
        var headers = new HeaderDictionary();
        if (header is not null) headers[header] = "203.0.113.7";
        return ResetCodeDelivery.IsLocalOnly(
            remote is null ? null : IPAddress.Parse(remote), host, headers, listen ?? ["http://localhost:5000"], origins);
    }

    [TestMethod]
    [DataRow("127.0.0.1", "http://localhost:5000")]
    [DataRow("127.0.0.1", "http://127.0.0.1:5000")]
    [DataRow("::1", "http://[::1]:5000")]
    [DataRow("::ffff:127.0.0.1", "https://localhost:5001")]
    public void Loopback_Request_To_A_Loopback_Listener_Is_Local(string remote, string listen) =>
        Assert.IsTrue(IsLocalOnly(remote, [listen]));

    [TestMethod]
    [DataRow("192.168.1.20")]
    [DataRow("2001:db8::1")]
    [DataRow(null)]
    public void Remote_Or_Unknown_Caller_Is_Not_Local(string? remote) => Assert.IsFalse(IsLocalOnly(remote));

    [TestMethod]
    [DataRow("http://0.0.0.0:5000")]
    [DataRow("http://[::]:5000")]
    [DataRow("http://*:5000")]
    [DataRow("http://+:5000")]
    [DataRow("http://192.168.1.10:5000")]
    [DataRow("http://unix:/run/pstotp.sock")]
    public void Listener_Reachable_Some_Other_Way_Is_Not_Local(string listen) =>
        Assert.IsFalse(IsLocalOnly(listen: [listen]));

    [TestMethod]
    public void Every_Listener_Must_Be_Loopback() =>
        Assert.IsFalse(IsLocalOnly(listen: ["http://localhost:5000", "http://0.0.0.0:5001"]));

    [TestMethod]
    public void Unknown_Listen_Addresses_Are_Not_Local() => Assert.IsFalse(IsLocalOnly(listen: []));

    [TestMethod]
    [DataRow("X-Forwarded-For")]
    [DataRow("X-Forwarded-Host")]
    [DataRow("X-Forwarded-Proto")]
    [DataRow("X-Original-For")]
    [DataRow("X-Real-IP")]
    [DataRow("Forwarded")]
    [DataRow("Via")]
    public void Proxied_Request_Is_Not_Local(string header) => Assert.IsFalse(IsLocalOnly(header: header));

    [TestMethod]
    [DataRow("localhost")]
    [DataRow("127.0.0.1:5000")]
    [DataRow("[::1]:5000")]
    public void Loopback_Host_Is_Local(string host) => Assert.IsTrue(IsLocalOnly(host: host));

    // DNS rebinding: a website points its own domain at 127.0.0.1, so the user's browser calls this server for it.
    [TestMethod]
    [DataRow("evil.example:5000")]
    [DataRow("localhost.evil.example")]
    [DataRow("")]
    [DataRow(null)]
    public void Other_Host_Is_Not_Local(string? host) => Assert.IsFalse(IsLocalOnly(host: host));

    // A proxy that adds no headers looks like a local caller, but its public origin has to be in AllowedOrigins.
    [TestMethod]
    [DataRow("https://totp.example.com")]
    [DataRow("http://localhost:5000;https://totp.example.com")]
    [DataRow("not a url")]
    public void Public_Allowed_Origin_Is_Not_Local(string origins) => Assert.IsFalse(IsLocalOnly(origins: origins));
}
