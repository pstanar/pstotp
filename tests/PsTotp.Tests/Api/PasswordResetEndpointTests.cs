using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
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

        // Begin + verify
        var beginJson = await BeginPasswordResetAsync(email);
        var sessionId = beginJson.GetProperty("resetSessionId").GetString();
        var code = await GetResetCodeAsync(sessionId);

        await Client.PostAsJsonAsync("/api/auth/password/reset/verify",
            new { resetSessionId = sessionId, verificationCode = code });

        // Complete with new verifier
        var dummyNonce = Convert.ToBase64String(new byte[12]);
        var dummyCiphertext = Convert.ToBase64String(new byte[48]);
        var completeResp = await Client.PostAsJsonAsync("/api/auth/password/reset/complete", new
        {
            resetSessionId = sessionId,
            newVerifier = new
            {
                verifier = TestDataHelper.NewTestVerifierBase64,
                kdf = new { algorithm = "argon2id", memoryMb = 64, iterations = 3, parallelism = 4, salt = TestDataHelper.TestSaltBase64 },
            },
            newPasswordEnvelope = new { ciphertext = dummyCiphertext, nonce = dummyNonce, version = 1 },
        });
        Assert.AreEqual(HttpStatusCode.OK, completeResp.StatusCode);

        var result = await completeResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.IsTrue(result.TryGetProperty("device", out _));
    }

    [TestMethod]
    public async Task CompleteReset_Rejects_Unverified_Session()
    {
        var email = $"reset-{Guid.NewGuid():N}@example.com";
        await RegisterTestUserAsync(email);

        var beginJson = await BeginPasswordResetAsync(email);
        var sessionId = beginJson.GetProperty("resetSessionId").GetString();

        // Try to complete without verifying code
        var dummyNonce = Convert.ToBase64String(new byte[12]);
        var dummyCiphertext = Convert.ToBase64String(new byte[48]);
        var completeResp = await Client.PostAsJsonAsync("/api/auth/password/reset/complete", new
        {
            resetSessionId = sessionId,
            newVerifier = new
            {
                verifier = TestDataHelper.NewTestVerifierBase64,
                kdf = new { algorithm = "argon2id", memoryMb = 64, iterations = 3, parallelism = 4, salt = TestDataHelper.TestSaltBase64 },
            },
            newPasswordEnvelope = new { ciphertext = dummyCiphertext, nonce = dummyNonce, version = 1 },
        });
        Assert.AreEqual(HttpStatusCode.BadRequest, completeResp.StatusCode);
    }

    public TestContext TestContext { get; set; } = null!;
}
