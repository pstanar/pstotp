using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Application.DTOs;
using PsTotp.Server.Domain.Entities;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

[TestClass]
public class PasswordResetEndpointTests : IntegrationTestBase
{
    // Pinned: optional local settings files on the machine could set it.
    protected override Dictionary<string, string?> GetAdditionalConfig() =>
        new() { ["AllowedOrigins"] = "http://localhost:5000" };

    [TestMethod]
    [DataRow("http://0.0.0.0:5000")]
    [DataRow(null)]
    public async Task BeginPasswordReset_Without_Email_Service_Does_Not_Return_The_Code(string? listenAddress)
    {
        if (listenAddress is not null) SetListenAddresses(listenAddress);

        var json = await BeginPasswordResetAsync(NewEmail());

        Assert.IsTrue(json.TryGetProperty("resetSessionId", out _));
        Assert.IsFalse(json.GetProperty("codeSent").GetBoolean());
        Assert.IsFalse(json.TryGetProperty("verificationCode", out _));
    }

    [TestMethod]
    public async Task BeginPasswordReset_Returns_The_Code_To_A_Local_User_Of_A_Loopback_Server()
    {
        SetListenAddresses("http://localhost:5000");

        var json = await BeginPasswordResetAsync(NewEmail());

        Assert.AreEqual(await GetResetCodeAsync(json.GetProperty("resetSessionId").GetString()),
            json.GetProperty("verificationCode").GetString());
    }

    [TestMethod]
    public async Task BeginPasswordReset_Through_A_Local_Proxy_Does_Not_Return_The_Code()
    {
        SetListenAddresses("http://localhost:5000");
        Client.DefaultRequestHeaders.Add("X-Forwarded-For", "127.0.0.1");

        var json = await BeginPasswordResetAsync(NewEmail());

        Assert.IsFalse(json.TryGetProperty("verificationCode", out _));
    }

    [TestMethod]
    public async Task BeginPasswordReset_For_Another_Host_Name_Does_Not_Return_The_Code()
    {
        SetListenAddresses("http://localhost:5000");
        Client.DefaultRequestHeaders.Host = "evil.example:5000";

        var json = await BeginPasswordResetAsync(NewEmail());

        Assert.IsFalse(json.TryGetProperty("verificationCode", out _));
    }

    [TestMethod]
    public async Task BeginPasswordReset_Enumeration_Resistant()
    {
        // Unknown email should still return success shape
        var json = await BeginPasswordResetAsync("nonexistent@example.com");
        Assert.IsTrue(json.TryGetProperty("resetSessionId", out _));
    }

    [TestMethod]
    public async Task VerifyCode_Returns_KdfConfig()
    {
        var email = $"reset-{Guid.NewGuid():N}@example.com";
        await RegisterTestUserAsync(email);

        var beginJson = await BeginPasswordResetAsync(email);
        var sessionId = beginJson.GetProperty("resetSessionId").GetString();
        var code = await GetResetCodeAsync(sessionId);

        var verifyResp = await Client.PostAsJsonAsync("/api/auth/password/reset/verify",
            new { resetSessionId = sessionId, verificationCode = code });
        Assert.AreEqual(HttpStatusCode.OK, verifyResp.StatusCode);

        var verifyJson = await verifyResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.IsTrue(verifyJson.GetProperty("verified").GetBoolean());
        Assert.IsTrue(verifyJson.TryGetProperty("kdf", out _));
    }

    [TestMethod]
    public async Task VerifyCode_Rejects_Wrong_Code()
    {
        var email = $"reset-{Guid.NewGuid():N}@example.com";
        await RegisterTestUserAsync(email);

        var beginJson = await BeginPasswordResetAsync(email);
        var sessionId = beginJson.GetProperty("resetSessionId").GetString();

        var verifyResp = await Client.PostAsJsonAsync("/api/auth/password/reset/verify",
            new { resetSessionId = sessionId, verificationCode = "000000" });
        Assert.AreEqual(HttpStatusCode.BadRequest, verifyResp.StatusCode);
    }

    [TestMethod]
    public async Task CompleteReset_Updates_Password()
    {
        var email = $"reset-{Guid.NewGuid():N}@example.com";
        await RegisterTestUserAsync(email);

        var completeResp = await Client.PostAsJsonAsync("/api/auth/password/reset/complete",
            PasswordResetBody(await VerifiedPasswordResetAsync(email)));
        Assert.AreEqual(HttpStatusCode.OK, completeResp.StatusCode);

        var result = await completeResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.IsTrue(result.TryGetProperty("device", out _));
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task CompleteReset_Without_A_Known_Device_Is_Refused(bool sendsUnknownKey)
    {
        var email = NewEmail();
        var (registered, _) = await RegisterTestUserAsync(email);
        var userId = Guid.Parse(registered.UserId);
        var before = await ActiveEnvelopesAsync(userId);

        var sessionId = await VerifiedPasswordResetAsync(email, sendsUnknownKey ? NewDeviceKey() : "");
        var response = await Client.PostAsJsonAsync("/api/auth/password/reset/complete",
            PasswordResetBody(sessionId), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.CancellationToken);
        Assert.AreEqual("This browser is not an approved device of the account.", body.GetProperty("error").GetString());

        // The account is as it was: the sessions, the envelopes and the old password.
        var refresh = await Client.PostAsJsonAsync("/api/auth/refresh",
            new { refreshToken = registered.RefreshToken }, TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, refresh.StatusCode);
        CollectionAssert.AreEquivalent(before, await ActiveEnvelopesAsync(userId));
        Assert.AreEqual("approved", (await LoginTestUserAsync(email)).Device.Status);
    }

    [TestMethod]
    public async Task CompleteReset_On_A_Device_Revoked_Meanwhile_Is_Refused()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        var sessionId = await VerifiedPasswordResetAsync(email);
        var (scope, db) = GetDbContext();
        using (scope)
        {
            var device = await db.Devices.SingleAsync(d => d.User.Email == email, TestContext.CancellationToken);
            device.Status = DeviceStatus.Revoked;
            device.RevokedAt = DateTime.UtcNow;
            // Another approved device must not take its place.
            db.Devices.Add(new Device
            {
                Id = Guid.NewGuid(), UserId = device.UserId, DeviceName = "Other", Platform = "test", ClientType = "mobile",
                Status = DeviceStatus.Approved, CreatedAt = DateTime.UtcNow, ApprovedAt = DateTime.UtcNow,
            });
            await db.SaveChangesAsync(TestContext.CancellationToken);
        }

        var response = await Client.PostAsJsonAsync("/api/auth/password/reset/complete",
            PasswordResetBody(sessionId), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
        // The old password still works.
        await LoginTestUserAsync(email);
    }

    [TestMethod]
    public async Task Every_Reset_Gets_A_Device_Challenge()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);

        Assert.IsNotNull(DeviceChallengeIn(await BeginPasswordResetAsync(email)), "an approved device");
        Assert.IsNotNull(DeviceChallengeIn(await BeginPasswordResetAsync(email, NewDeviceKey())), "an unknown device");
        Assert.IsNotNull(DeviceChallengeIn(await BeginPasswordResetAsync(NewEmail())), "an unknown email");
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task The_Code_Alone_Gives_No_Envelope_And_No_Reset(bool wrongProof)
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        var begin = await BeginPasswordResetAsync(email);

        var body = await VerifyAsync(begin, wrongProof ? TestDeviceKeys.WrongProof : null);

        Assert.IsTrue(body.GetProperty("verified").GetBoolean());
        Assert.IsFalse(body.TryGetProperty("deviceEnvelope", out _));
        var response = await Client.PostAsJsonAsync("/api/auth/password/reset/complete",
            PasswordResetBody(begin.GetProperty("resetSessionId").GetString()), TestContext.CancellationToken);
        await AssertErrorAsync(response, HttpStatusCode.BadRequest, "This browser is not an approved device of the account.");
        await LoginTestUserAsync(email);
    }

    [TestMethod]
    public async Task The_Code_With_The_Device_Proof_Gives_The_Envelope()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        var begin = await BeginPasswordResetAsync(email);

        var body = await VerifyAsync(begin, ResetDeviceProof(begin));

        Assert.AreEqual(JsonValueKind.Object, body.GetProperty("deviceEnvelope").ValueKind);
    }

    [TestMethod]
    public async Task CompleteReset_Rejects_Unverified_Session()
    {
        var email = $"reset-{Guid.NewGuid():N}@example.com";
        await RegisterTestUserAsync(email);

        var beginJson = await BeginPasswordResetAsync(email);
        var sessionId = beginJson.GetProperty("resetSessionId").GetString();

        // Try to complete without verifying code
        var completeResp = await Client.PostAsJsonAsync("/api/auth/password/reset/complete", PasswordResetBody(sessionId));
        Assert.AreEqual(HttpStatusCode.BadRequest, completeResp.StatusCode);
    }

    private async Task<JsonElement> VerifyAsync(JsonElement begin, DeviceProofDto? deviceProof)
    {
        var resetSessionId = begin.GetProperty("resetSessionId").GetString();
        var response = await Client.PostAsJsonAsync("/api/auth/password/reset/verify",
            new { resetSessionId, verificationCode = await GetResetCodeAsync(resetSessionId), deviceProof }, TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.CancellationToken);
    }

    private async Task<List<Guid>> ActiveEnvelopesAsync(Guid userId)
    {
        var (scope, db) = GetDbContext();
        using (scope)
            return await db.VaultKeyEnvelopes.Where(e => e.UserId == userId && e.RevokedAt == null)
                .Select(e => e.Id).ToListAsync(TestContext.CancellationToken);
    }

    public TestContext TestContext { get; set; } = null!;
}
