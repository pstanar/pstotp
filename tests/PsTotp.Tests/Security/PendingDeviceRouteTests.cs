using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Security;

/// <summary>A device that nobody approved must get nothing, whichever endpoint it calls and whatever its role.</summary>
[TestClass]
public class PendingDeviceRouteTests : IntegrationTestBase
{
    protected override Dictionary<string, string?> GetAdditionalConfig() => new() { ["Admins:0"] = "admin@example.com" };

    [TestMethod]
    public async Task Every_Protected_Route_Refuses_A_Pending_Device()
    {
        await RegisterTestUserAsync("admin@example.com");
        // An admin's password, from a new device: the token carries the admin role.
        var login = await LoginTestUserAsync("admin@example.com", "New laptop", TestDataHelper.TestSaltBase64);
        Assert.AreEqual("pending", login.Device.Status);

        // Read from the routing table, so an endpoint added later is covered without touching this test.
        var routes = GetProtectedRoutes();
        Assert.IsTrue(routes.Any(r => r.Path.StartsWith("/api/admin/", StringComparison.Ordinal)));
        Assert.IsTrue(routes.Any(r => r.Path == "/api/vault/icon-library"));

        var wrong = new List<string>();
        foreach (var (method, path) in routes)
        {
            using var request = new HttpRequestMessage(new HttpMethod(method), path);
            request.Headers.Authorization = new("Bearer", login.AccessToken);
            if (path == "/api/admin/restore")
                request.Content = new MultipartFormDataContent
                {
                    { new ByteArrayContent([1]), "file", "backup.json" },
                    { new StringContent("password"), "password" },
                };
            else if (method is "POST" or "PUT")
                request.Content = JsonContent.Create(new { });

            using var response = await Client.SendAsync(request, TestContext.CancellationToken);
            if (response.StatusCode != HttpStatusCode.Forbidden)
                wrong.Add($"{method} {path}: {(int)response.StatusCode}");
        }

        Assert.IsEmpty(wrong, string.Join(Environment.NewLine, wrong));
    }

    private List<(string Method, string Path)> GetProtectedRoutes()
    {
        var (scope, _) = GetDbContext();
        using (scope)
        {
            return scope.ServiceProvider.GetRequiredService<EndpointDataSource>().Endpoints
                .OfType<RouteEndpoint>()
                .Where(e => e.Metadata.GetMetadata<IAuthorizeData>() is not null)
                .SelectMany(e => e.Metadata.GetRequiredMetadata<HttpMethodMetadata>().HttpMethods.Select(method =>
                    (method, "/" + string.Join('/', e.RoutePattern.PathSegments.Select(s =>
                        s.Parts[0] is Microsoft.AspNetCore.Routing.Patterns.RoutePatternLiteralPart literal
                            ? literal.Content
                            : Guid.NewGuid().ToString())))))
                .ToList();
        }
    }

    public TestContext TestContext { get; set; } = null!;
}
