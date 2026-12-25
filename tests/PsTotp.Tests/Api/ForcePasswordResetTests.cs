using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>A forced password reset keeps the account out of its vault until the password is replaced, and no longer.</summary>
[TestClass]
public class ForcePasswordResetTests : IntegrationTestBase
{
    protected override Dictionary<string, string?> GetAdditionalConfig() => new()
    {
        ["Admins:0"] = "admin@example.com",
    };

    [TestMethod]
    public async Task Changing_The_Password_Lifts_A_Forced_Reset()
    {
        var (client, email) = await ForcedUserAsync();
        Assert.AreEqual(HttpStatusCode.Forbidden, (await client.GetAsync("/api/vault", TestContext.CancellationToken)).StatusCode);

        var change = await client.PostAsJsonAsync("/api/account/password/change",
            PasswordChangeBody(await GetStepUpProofAsync(email)), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.OK, change.StatusCode);
        Assert.AreEqual(HttpStatusCode.OK, (await VaultAsync(change)).StatusCode);
    }

    [TestMethod]
    public async Task Resetting_The_Password_Lifts_A_Forced_Reset()
    {
        var (_, email) = await ForcedUserAsync();

        var reset = await Client.PostAsJsonAsync("/api/auth/password/reset/complete",
            PasswordResetBody(await VerifiedPasswordResetAsync(email)), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.OK, reset.StatusCode);
        Assert.AreEqual(HttpStatusCode.OK, (await VaultAsync(reset)).StatusCode);
    }

    [TestMethod]
    public async Task A_Wrong_Current_Password_Keeps_The_Forced_Reset()
    {
        var (client, email) = await ForcedUserAsync();

        var change = await client.PostAsJsonAsync("/api/account/password/change",
            PasswordChangeBody(await GetStepUpProofAsync(email, wrongPassword: true)), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.Unauthorized, change.StatusCode);
        Assert.AreEqual(HttpStatusCode.Forbidden, (await client.GetAsync("/api/vault", TestContext.CancellationToken)).StatusCode);
    }

    private async Task<(HttpClient client, string email)> ForcedUserAsync()
    {
        var (admin, _) = await RegisterAdminAsync();
        var email = NewEmail();
        var (user, client) = await RegisterTestUserAsync(email);
        var forced = await admin.PostAsync($"/api/admin/users/{user.UserId}/force-password-reset", null);
        forced.EnsureSuccessStatusCode();
        admin.Dispose();
        return (client, email);
    }

    /// <summary>Reads the vault with the access token that <paramref name="signIn"/> returned.</summary>
    private async Task<HttpResponseMessage> VaultAsync(HttpResponseMessage signIn)
    {
        var body = await signIn.Content.ReadFromJsonAsync<JsonElement>(TestContext.CancellationToken);
        var request = new HttpRequestMessage(HttpMethod.Get, "/api/vault");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", body.GetProperty("accessToken").GetString());
        return await Client.SendAsync(request, TestContext.CancellationToken);
    }

    public TestContext TestContext { get; set; } = null!;
}
