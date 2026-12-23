using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Domain.Entities;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Security;

/// <summary>A token refresh takes the admin role from the current <c>Admins</c> setting, not from the last login.</summary>
[TestClass]
public class AdminRoleRefreshTests : IntegrationTestBase
{
    protected override Dictionary<string, string?> GetAdditionalConfig() => new() { ["Admins:0"] = "admin@example.com" };

    [TestMethod]
    public async Task Refresh_Drops_The_Role_Of_An_Account_No_Longer_Listed()
    {
        var (status, role) = await RefreshWithStoredRoleAsync("former@example.com", UserRole.Admin);

        Assert.AreEqual(HttpStatusCode.Forbidden, status);
        Assert.AreEqual(UserRole.User, role);
    }

    [TestMethod]
    public async Task Refresh_Grants_The_Role_To_A_Newly_Listed_Account()
    {
        var (status, role) = await RefreshWithStoredRoleAsync("admin@example.com", UserRole.User);

        Assert.AreEqual(HttpStatusCode.OK, status);
        Assert.AreEqual(UserRole.Admin, role);
    }

    /// <summary>
    /// Signs in, overwrites the stored role (as if <c>Admins</c> had changed since), refreshes, and returns what an
    /// admin endpoint answers to the new access token together with the role now stored.
    /// </summary>
    private async Task<(HttpStatusCode status, UserRole role)> RefreshWithStoredRoleAsync(string email, UserRole stored)
    {
        var (_, registered) = await RegisterTestUserAsync(email);
        registered.Dispose();
        var login = await LoginTestUserAsync(email);

        var (scope, db) = GetDbContext();
        using (scope)
            await db.Users.Where(u => u.Email == email).ExecuteUpdateAsync(s => s.SetProperty(u => u.Role, stored));

        var refresh = await Client.PostAsJsonAsync("/api/auth/refresh", new { refreshToken = login.RefreshToken });
        Assert.AreEqual(HttpStatusCode.OK, refresh.StatusCode);
        var tokens = await refresh.Content.ReadFromJsonAsync<JsonElement>();

        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/admin/users");
        request.Headers.Authorization =
            new AuthenticationHeaderValue("Bearer", tokens.GetProperty("accessToken").GetString());
        var response = await Client.SendAsync(request);

        var (readScope, readDb) = GetDbContext();
        using (readScope)
            return (response.StatusCode, (await readDb.Users.SingleAsync(u => u.Email == email)).Role);
    }
}
