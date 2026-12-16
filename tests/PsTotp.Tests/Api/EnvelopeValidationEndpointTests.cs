using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>
/// The password and recovery envelopes a client sends are shape-checked at the boundary: a malformed one is a
/// 400 before any step-up proof is consumed, never a server error, and never stored as a corrupted envelope.
/// </summary>
[TestClass]
public class EnvelopeValidationEndpointTests : IntegrationTestBase
{
    private static readonly string GoodNonce = Convert.ToBase64String(new byte[12]);
    private static readonly string GoodCiphertext = Convert.ToBase64String(new byte[48]);

    private static JsonObject Envelope(string kind) => kind switch
    {
        "!!not base64!!" => new() { ["ciphertext"] = "!!not base64!!", ["nonce"] = GoodNonce, ["version"] = 1 },
        "wrong nonce length" => new() { ["ciphertext"] = GoodCiphertext, ["nonce"] = Convert.ToBase64String(new byte[8]), ["version"] = 1 },
        "short ciphertext" => new() { ["ciphertext"] = Convert.ToBase64String(new byte[8]), ["nonce"] = GoodNonce, ["version"] = 1 },
        "oversized ciphertext" => new() { ["ciphertext"] = Convert.ToBase64String(new byte[100_000]), ["nonce"] = GoodNonce, ["version"] = 1 },
        _ => new() { ["ciphertext"] = GoodCiphertext, ["nonce"] = "", ["version"] = 1 },
    };

    // --- Password change: both envelopes, and the proof survives the rejection ---

    [TestMethod]
    [DataRow("!!not base64!!")]
    [DataRow("wrong nonce length")]
    [DataRow("short ciphertext")]
    [DataRow("oversized ciphertext")]
    [DataRow("empty nonce")]
    public async Task PasswordChange_With_A_Malformed_Recovery_Envelope_Is_Rejected_And_The_Proof_Stays_Usable(string kind)
    {
        var email = NewEmail();
        var (_, client) = await RegisterTestUserAsync(email);
        var proof = await GetStepUpProofAsync(email);

        var body = JsonSerializer.SerializeToNode(PasswordChangeBody(proof))!.AsObject();
        body["newRecoveryEnvelope"] = Envelope(kind);
        var rejected = await client.PostAsJsonAsync("/api/account/password/change", body, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, rejected.StatusCode);
        var ok = await client.PostAsJsonAsync("/api/account/password/change", PasswordChangeBody(proof), TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, ok.StatusCode);
    }

    [TestMethod]
    public async Task PasswordChange_With_A_Malformed_Password_Envelope_Is_Rejected()
    {
        var email = NewEmail();
        var (_, client) = await RegisterTestUserAsync(email);
        var proof = await GetStepUpProofAsync(email);

        var body = JsonSerializer.SerializeToNode(PasswordChangeBody(proof))!.AsObject();
        body["newPasswordEnvelope"] = Envelope("wrong nonce length");
        var rejected = await client.PostAsJsonAsync("/api/account/password/change", body, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, rejected.StatusCode);
    }

    // --- Regeneration: nothing replaced, proof not consumed ---

    [TestMethod]
    [DataRow("!!not base64!!")]
    [DataRow("wrong nonce length")]
    [DataRow("short ciphertext")]
    [DataRow("oversized ciphertext")]
    [DataRow("empty nonce")]
    public async Task Regenerate_With_A_Malformed_Envelope_Is_Rejected_Without_Replacing_Anything(string kind)
    {
        var email = NewEmail();
        var (result, client) = await RegisterTestUserAsync(email);
        var proof = await GetStepUpProofAsync(email);

        var body = JsonSerializer.SerializeToNode(RegenerateBody(proof))!.AsObject();
        var bad = Envelope(kind);
        var rotated = body["rotatedRecovery"]!.AsObject();
        rotated["recoveryEnvelopeCiphertext"] = bad["ciphertext"]!.GetValue<string>();
        rotated["recoveryEnvelopeNonce"] = bad["nonce"]!.GetValue<string>();
        var rejected = await client.PostAsJsonAsync("/api/recovery/codes/regenerate", body, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, rejected.StatusCode);
        var (scope, db) = GetDbContext();
        using (scope)
        {
            var userId = Guid.Parse(result.UserId);
            Assert.HasCount(0, await db.RecoveryCodes
                .Where(c => c.UserId == userId && c.ReplacedAt != null).ToListAsync(TestContext.CancellationToken));
        }
        var ok = await client.PostAsJsonAsync("/api/recovery/codes/regenerate", RegenerateBody(proof), TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, ok.StatusCode);
    }

    // --- Registration and password reset ---

    [TestMethod]
    [DataRow("!!not base64!!")]
    [DataRow("wrong nonce length")]
    [DataRow("short ciphertext")]
    [DataRow("oversized ciphertext")]
    [DataRow("empty nonce")]
    public async Task Registration_With_A_Malformed_Envelope_Is_Rejected_And_Creates_No_Account(string kind)
    {
        var email = NewEmail();
        var forPassword = JsonSerializer.SerializeToNode(TestDataHelper.CreateRegisterRequest(email))!;
        forPassword["passwordEnvelope"] = Envelope(kind);
        var forRecovery = JsonSerializer.SerializeToNode(TestDataHelper.CreateRegisterRequest(email))!;
        forRecovery["recovery"]!["recoveryEnvelopeNonce"] = Envelope(kind)["nonce"]!.GetValue<string>();
        forRecovery["recovery"]!["recoveryEnvelopeCiphertext"] = Envelope(kind)["ciphertext"]!.GetValue<string>();

        Assert.AreEqual(HttpStatusCode.BadRequest,
            (await Client.PostAsJsonAsync("/api/auth/register", forPassword, TestContext.CancellationToken)).StatusCode);
        Assert.AreEqual(HttpStatusCode.BadRequest,
            (await Client.PostAsJsonAsync("/api/auth/register", forRecovery, TestContext.CancellationToken)).StatusCode);

        var (scope, db) = GetDbContext();
        using (scope)
        {
            Assert.IsFalse(await db.Users.AnyAsync(u => u.Email == email, TestContext.CancellationToken));
        }
    }

    [TestMethod]
    public async Task Password_Reset_With_A_Malformed_Envelope_Is_Rejected_And_The_Reset_Session_Stays_Usable()
    {
        var email = $"reset-{Guid.NewGuid():N}@example.com";
        await RegisterTestUserAsync(email);
        var beginResponse = await Client.PostAsJsonAsync("/api/auth/password/reset/begin", new { email }, TestContext.CancellationToken);
        var begin = await beginResponse.Content.ReadFromJsonAsync<JsonElement>(TestContext.CancellationToken);
        var sessionId = begin.GetProperty("resetSessionId").GetString();
        await Client.PostAsJsonAsync("/api/auth/password/reset/verify", new
        {
            resetSessionId = sessionId,
            verificationCode = begin.GetProperty("verificationCode").GetString(),
        }, TestContext.CancellationToken);

        object Complete(object envelope) => new
        {
            resetSessionId = sessionId,
            newVerifier = new
            {
                verifier = TestDataHelper.NewTestVerifierBase64,
                kdf = new { algorithm = "argon2id", memoryMb = 64, iterations = 3, parallelism = 4, salt = TestDataHelper.TestSaltBase64 },
            },
            newPasswordEnvelope = envelope,
        };

        var bad = await Client.PostAsJsonAsync("/api/auth/password/reset/complete", Complete(Envelope("wrong nonce length")), TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.BadRequest, bad.StatusCode);

        var ok = await Client.PostAsJsonAsync("/api/auth/password/reset/complete",
            Complete(new { ciphertext = GoodCiphertext, nonce = GoodNonce, version = 1 }), TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, ok.StatusCode);
    }

    public TestContext TestContext { get; set; } = null!;
}
