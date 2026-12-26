using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Domain.Entities;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>A value that should be base64 and isn't is the client's mistake: it is refused, not an unhandled error.</summary>
[TestClass]
public class MalformedBase64Tests : IntegrationTestBase
{
    private const string Bad = "not base64!";

    protected override Dictionary<string, string?> GetAdditionalConfig() => new() { ["Recovery:HoldPeriodHours"] = "0" };

    private static object BadEnvelope => new { ciphertext = Bad, nonce = Bad, version = 1 };

    [TestMethod]
    [DataRow(Bad)]
    [DataRow("")]
    public async Task Vault_Entry_Payload(string payload)
    {
        var (_, client) = await RegisterTestUserAsync();

        var response = await client.PutAsJsonAsync($"/api/vault/{Guid.NewGuid()}",
            new { entryPayload = payload, entryVersion = 0 }, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [TestMethod]
    public async Task Refresh_Token()
    {
        var response = await Client.PostAsJsonAsync("/api/auth/refresh", new { refreshToken = Bad }, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [TestMethod]
    public async Task Logging_Out_With_A_Bad_Token_Still_Works()
    {
        var response = await Client.PostAsJsonAsync("/api/auth/logout", new { refreshToken = Bad }, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
    }

    [TestMethod]
    [DataRow("passwordVerifier", "verifier")]
    [DataRow("deviceEnvelope", "ciphertext")]
    [DataRow("recovery", "recoveryCodeSalt")]
    [DataRow("recovery", "recoveryCodeHashes")]
    public async Task Registration(string part, string field)
    {
        var body = JsonSerializer.SerializeToNode(TestDataHelper.CreateRegisterRequest())!;
        body[part]![field] = field == "recoveryCodeHashes" ? new JsonArray(Bad) : Bad;

        var response = await Client.PostAsJsonAsync("/api/auth/register", body, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [TestMethod]
    public async Task Password_Change_Verifier()
    {
        var email = NewEmail();
        var (_, client) = await RegisterTestUserAsync(email);
        var body = JsonSerializer.SerializeToNode(PasswordChangeBody(await GetStepUpProofAsync(email)), JsonOptions)!;
        body["newVerifier"]!["verifier"] = Bad;

        var response = await client.PostAsJsonAsync("/api/account/password/change", body, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [TestMethod]
    public async Task Password_Reset_Verifier()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        var body = PasswordResetBody(await VerifiedPasswordResetAsync(email));
        body["newVerifier"]!["verifier"] = Bad;

        var response = await Client.PostAsJsonAsync("/api/auth/password/reset/complete", body, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [TestMethod]
    public async Task Device_Approval_Envelope()
    {
        var email = NewEmail();
        var (_, client) = await RegisterTestUserAsync(email);
        var pending = (await LoginTestUserAsync(email, "New Device")).Device.DeviceId;

        var response = await client.PostAsJsonAsync($"/api/devices/{pending}/approve",
            new { approvalRequestId = pending, approvalAuth = new { type = "device" }, deviceEnvelope = BadEnvelope },
            TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [TestMethod]
    public async Task Own_Device_Envelope()
    {
        var (_, client) = await RegisterTestUserAsync();

        var response = await client.PutAsJsonAsync("/api/devices/self/envelope", BadEnvelope, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [TestMethod]
    public async Task Regenerated_Recovery_Code_Hashes()
    {
        var email = NewEmail();
        var (_, client) = await RegisterTestUserAsync(email);

        var response = await client.PostAsJsonAsync("/api/recovery/codes/regenerate",
            RegenerateBody(await GetStepUpProofAsync(email), [Bad]), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [TestMethod]
    public async Task Recovery_Device_Envelope()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        var sessionId = await StartRecoveryAsync(email);
        var material = await (await GetRecoveryMaterialAsync(sessionId, NewDeviceKey()))
            .Content.ReadFromJsonAsync<JsonElement>(TestContext.CancellationToken);

        var response = await Client.PostAsJsonAsync($"/api/recovery/session/{sessionId}/complete", new
        {
            replacementDeviceId = material.GetProperty("replacementDeviceId").GetGuid(),
            deviceEnvelope = BadEnvelope,
            rotatedRecovery = JsonSerializer.SerializeToNode(TestDataHelper.CreateRegisterRequest())!["recovery"],
        }, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [TestMethod]
    [DataRow("""{"id":"!!!","rawId":"!!!","type":"public-key","response":{}}""")]
    [DataRow("null")]
    public async Task Passkey_Assertion(string assertion)
    {
        var email = NewEmail();
        var (result, _) = await RegisterTestUserAsync(email);
        var (scope, db) = GetDbContext();
        using (scope)
        {
            db.WebAuthnCredentials.Add(new WebAuthnCredential
            {
                Id = Guid.NewGuid(), UserId = Guid.Parse(result.UserId), CredentialId = [1, 2, 3], PublicKey = [1],
                CreatedAt = DateTime.UtcNow,
            });
            await db.SaveChangesAsync(TestContext.CancellationToken);
        }
        var begin = await (await Client.PostAsJsonAsync("/api/webauthn/assert/begin", new { email }, TestContext.CancellationToken))
            .Content.ReadFromJsonAsync<JsonElement>(TestContext.CancellationToken);

        var response = await Client.PostAsJsonAsync("/api/webauthn/assert/complete",
            new { ceremonyId = begin.GetProperty("ceremonyId").GetGuid(), assertionResponse = JsonNode.Parse(assertion) },
            TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [TestMethod]
    public async Task Passkey_Registration()
    {
        var (_, client) = await RegisterTestUserAsync();
        var begin = await (await client.PostAsync("/api/webauthn/register/begin", null, TestContext.CancellationToken))
            .Content.ReadFromJsonAsync<JsonElement>(TestContext.CancellationToken);

        var response = await client.PostAsJsonAsync("/api/webauthn/register/complete", new
        {
            ceremonyId = begin.GetProperty("ceremonyId").GetGuid(),
            friendlyName = "Key",
            attestationResponse = new { id = "!!!", rawId = "!!!", type = "public-key", response = new { } },
        }, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
    }

    public TestContext TestContext { get; set; } = null!;
}
