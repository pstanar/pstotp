using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>
/// Full WebAuthn ceremonies against the server's FIDO2 library, driven by a software authenticator: a real
/// registration and a real assertion with a verified signature and counter. The other WebAuthn tests stop at
/// the options and the rejections; these check the cryptographic verification itself.
/// </summary>
[TestClass]
public class WebAuthnCeremonyTests : IntegrationTestBase
{
    [TestMethod]
    public async Task A_Passkey_Registers_And_Then_Signs_In()
    {
        var email = NewEmail();
        var (result, client) = await RegisterTestUserAsync(email);
        using var authenticator = new SoftwareAuthenticator();

        await RegisterPasskeyAsync(client, authenticator);

        var response = await SignInAsync(email, Guid.Parse(result.UserId), authenticator, signCount: 1);
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode, await response.Content.ReadAsStringAsync(TestContext.CancellationToken));
        var login = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.CancellationToken);
        Assert.IsFalse(string.IsNullOrEmpty(login.GetProperty("accessToken").GetString()));

        // The stored counter advanced, and the credential records its use.
        var (scope, db) = GetDbContext();
        using (scope)
        {
            var credential = await db.WebAuthnCredentials.SingleAsync(TestContext.CancellationToken);
            Assert.AreEqual(1L, credential.SignCount);
            Assert.IsNotNull(credential.LastUsedAt);
        }
    }

    [TestMethod]
    public async Task An_Assertion_With_A_Corrupted_Signature_Is_Rejected()
    {
        var email = NewEmail();
        var (result, client) = await RegisterTestUserAsync(email);
        using var authenticator = new SoftwareAuthenticator();
        await RegisterPasskeyAsync(client, authenticator);

        var response = await SignInAsync(email, Guid.Parse(result.UserId), authenticator, signCount: 1, corruptSignature: true);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [TestMethod]
    public async Task A_Replayed_Counter_Is_Rejected()
    {
        // An authenticator whose counter does not advance looks like a cloned key.
        var email = NewEmail();
        var (result, client) = await RegisterTestUserAsync(email);
        using var authenticator = new SoftwareAuthenticator();
        await RegisterPasskeyAsync(client, authenticator);
        var userId = Guid.Parse(result.UserId);

        Assert.AreEqual(HttpStatusCode.OK, (await SignInAsync(email, userId, authenticator, signCount: 5)).StatusCode);

        var replay = await SignInAsync(email, userId, authenticator, signCount: 5);
        Assert.AreEqual(HttpStatusCode.BadRequest, replay.StatusCode);
    }

    [TestMethod]
    public async Task A_Registration_From_The_Wrong_Origin_Is_Rejected()
    {
        var (_, client) = await RegisterTestUserAsync(NewEmail());
        using var authenticator = new SoftwareAuthenticator();

        var begin = await BeginRegistrationAsync(client);
        var attestation = authenticator.Register(begin.Challenge, origin: "https://evil.example");
        var response = await client.PostAsJsonAsync("/api/webauthn/register/complete",
            new { ceremonyId = begin.CeremonyId, friendlyName = "Evil", attestationResponse = attestation }, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
    }

    // --- Helpers ---

    private sealed record Begin(Guid CeremonyId, string Challenge, JsonElement Options);

    private async Task<Begin> BeginRegistrationAsync(HttpClient client)
    {
        var response = await client.PostAsync("/api/webauthn/register/begin", null, TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        var json = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.CancellationToken);
        var options = json.GetProperty("publicKeyOptions");
        return new Begin(json.GetProperty("ceremonyId").GetGuid(), options.GetProperty("challenge").GetString()!, options);
    }

    private async Task RegisterPasskeyAsync(HttpClient client, SoftwareAuthenticator authenticator)
    {
        var begin = await BeginRegistrationAsync(client);
        Assert.AreEqual(SoftwareAuthenticator.RpId, begin.Options.GetProperty("rp").GetProperty("id").GetString(), begin.Options.GetRawText());

        var response = await client.PostAsJsonAsync("/api/webauthn/register/complete", new
        {
            ceremonyId = begin.CeremonyId,
            friendlyName = "Software key",
            attestationResponse = authenticator.Register(begin.Challenge),
        }, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode, await response.Content.ReadAsStringAsync(TestContext.CancellationToken));
    }

    private async Task<HttpResponseMessage> SignInAsync(
        string email, Guid userId, SoftwareAuthenticator authenticator, uint signCount, bool corruptSignature = false)
    {
        var beginResponse = await Client.PostAsJsonAsync("/api/webauthn/assert/begin", new { email }, TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, beginResponse.StatusCode);
        var begin = await beginResponse.Content.ReadFromJsonAsync<JsonElement>(TestContext.CancellationToken);
        var challenge = begin.GetProperty("publicKeyOptions").GetProperty("challenge").GetString()!;

        var assertion = authenticator.Assert(challenge, userId.ToByteArray(), signCount, corruptSignature);
        var login = JsonSerializer.SerializeToNode(TestDataHelper.CreateLoginRequest(email))!["device"]!;
        return await Client.PostAsJsonAsync("/api/webauthn/assert/complete", new
        {
            ceremonyId = begin.GetProperty("ceremonyId").GetGuid(),
            assertionResponse = assertion,
            device = login,
        }, TestContext.CancellationToken);
    }

    public TestContext TestContext { get; set; } = null!;
}
