using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Domain.Entities;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>
/// The step-up proof that password change and recovery-code regeneration require: throttling, auditing,
/// session binding, malformed input, single use, and what a password change does with the recovery
/// envelope.
/// </summary>
[TestClass]
public class StepUpProofTests : IntegrationTestBase
{
    protected override Dictionary<string, string?> GetAdditionalConfig() => new()
    {
        // Trust the synthetic loopback client of the test host, so X-Forwarded-For can stand in for other clients.
        ["ReverseProxy:KnownProxies:0"] = "127.0.0.1",
    };

    private const string RegenerateUrl = "/api/recovery/codes/regenerate";
    private const string PasswordChangeUrl = "/api/account/password/change";

    // --- Throttling and auditing ---

    [TestMethod]
    public async Task Regenerate_Failed_Proofs_Are_Throttled_And_Even_A_Good_Proof_Is_Then_Refused()
    {
        var email = NewEmail();
        var (result, client) = await RegisterTestUserAsync(email);

        for (var i = 0; i < 5; i++)
        {
            var wrong = await GetStepUpProofAsync(email, wrongPassword: true);
            var attempt = await client.PostAsJsonAsync(RegenerateUrl, RegenerateBody(wrong), TestContext.CancellationToken);
            Assert.AreEqual(HttpStatusCode.Unauthorized, attempt.StatusCode);
        }

        var good = await GetStepUpProofAsync(email);
        var response = await client.PostAsJsonAsync(RegenerateUrl, RegenerateBody(good), TestContext.CancellationToken);

        Assert.AreEqual((HttpStatusCode)429, response.StatusCode);
        await AssertRecoveryUntouchedAsync(Guid.Parse(result.UserId));
    }

    [TestMethod]
    public async Task PasswordChange_Failed_Proofs_Are_Throttled()
    {
        var email = NewEmail();
        var (_, client) = await RegisterTestUserAsync(email);

        for (var i = 0; i < 5; i++)
        {
            var wrong = await GetStepUpProofAsync(email, wrongPassword: true);
            var attempt = await client.PostAsJsonAsync(PasswordChangeUrl, PasswordChangeBody(wrong), TestContext.CancellationToken);
            Assert.AreEqual(HttpStatusCode.Unauthorized, attempt.StatusCode);
        }

        var good = await GetStepUpProofAsync(email);
        var response = await client.PostAsJsonAsync(PasswordChangeUrl, PasswordChangeBody(good), TestContext.CancellationToken);

        Assert.AreEqual((HttpStatusCode)429, response.StatusCode);
    }

    [TestMethod]
    public async Task Failed_Step_Up_Proofs_Do_Not_Lock_The_Owner_Out_Of_Login()
    {
        // A stolen access token must not be able to burn the login budget of the real owner.
        var email = NewEmail();
        var (_, client) = await RegisterTestUserAsync(email);

        for (var i = 0; i < 5; i++)
        {
            var wrong = await GetStepUpProofAsync(email, wrongPassword: true);
            await client.PostAsJsonAsync(RegenerateUrl, RegenerateBody(wrong), TestContext.CancellationToken);
        }

        var login = await LoginTestUserAsync(email);
        Assert.IsFalse(string.IsNullOrEmpty(login.AccessToken));
    }

    [TestMethod]
    public async Task A_Failed_Step_Up_Proof_Is_Audited_Like_A_Failed_Login()
    {
        var email = NewEmail();
        var (result, client) = await RegisterTestUserAsync(email);
        var wrong = await GetStepUpProofAsync(email, wrongPassword: true);

        await client.PostAsJsonAsync(RegenerateUrl, RegenerateBody(wrong), TestContext.CancellationToken);

        var (scope, db) = GetDbContext();
        using (scope)
        {
            var userId = Guid.Parse(result.UserId);
            var failures = await db.AuditEvents
                .Where(e => e.UserId == userId && e.EventType == "login_failed")
                .ToListAsync(TestContext.CancellationToken);
            Assert.HasCount(1, failures);
            StringAssert.Contains(failures[0].EventData, "StepUp");
        }
    }

    [TestMethod]
    public async Task A_Failed_Proof_Burns_Its_Session_So_A_Retry_Is_Not_Counted_Twice()
    {
        // Android's ApiClient re-sends a request that got a 401 once it has refreshed its token, so a
        // single typo arrives twice carrying the same session. It must cost one attempt, not two.
        var email = NewEmail();
        var (_, client) = await RegisterTestUserAsync(email);

        var proof = await GetStepUpProofAsync(email);
        var typo = proof with { ClientProof = (await GetStepUpProofAsync(email, wrongPassword: true)).ClientProof };
        Assert.AreEqual(HttpStatusCode.Unauthorized,
            (await client.PostAsJsonAsync(RegenerateUrl, RegenerateBody(typo), TestContext.CancellationToken)).StatusCode);

        // The session is gone: even the right answer to it is refused now, and the refusal is not counted.
        Assert.AreEqual(HttpStatusCode.Unauthorized,
            (await client.PostAsJsonAsync(RegenerateUrl, RegenerateBody(proof), TestContext.CancellationToken)).StatusCode);
        Assert.AreEqual(HttpStatusCode.Unauthorized,
            (await client.PostAsJsonAsync(RegenerateUrl, RegenerateBody(typo), TestContext.CancellationToken)).StatusCode);

        // One counted failure so far; three more still leave room (limit 5) for a correct password.
        for (var i = 0; i < 3; i++)
        {
            var wrong = await GetStepUpProofAsync(email, wrongPassword: true);
            await client.PostAsJsonAsync(RegenerateUrl, RegenerateBody(wrong), TestContext.CancellationToken);
        }
        var good = await GetStepUpProofAsync(email);
        var response = await client.PostAsJsonAsync(RegenerateUrl, RegenerateBody(good), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
    }

    // --- Session binding and malformed input ---

    [TestMethod]
    public async Task A_Proof_Answering_Another_Accounts_Login_Session_Is_Rejected_And_Leaves_That_Session_Alone()
    {
        var emailA = NewEmail();
        var (resultA, clientA) = await RegisterTestUserAsync(emailA);
        var emailB = NewEmail();
        await RegisterTestUserAsync(emailB);

        // All test accounts share one verifier, so this proof is arithmetically valid: only the
        // session-to-account binding can refuse it.
        var proofForB = await GetStepUpProofAsync(emailB);
        var response = await clientA.PostAsJsonAsync(RegenerateUrl, RegenerateBody(proofForB), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
        await AssertRecoveryUntouchedAsync(Guid.Parse(resultA.UserId));

        // B's session was not consumed: B can still finish their own login with it.
        var complete = await Client.PostAsJsonAsync("/api/auth/login/complete",
            new { proofForB.LoginSessionId, proofForB.ClientProof }, TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, complete.StatusCode);
    }

    [TestMethod]
    [DataRow("not base64!!")]
    [DataRow("")]
    public async Task A_Malformed_Proof_Is_Unauthorized_Not_A_Server_Error(string clientProof)
    {
        var email = NewEmail();
        var (_, client) = await RegisterTestUserAsync(email);
        var proof = await GetStepUpProofAsync(email);

        var response = await client.PostAsJsonAsync(RegenerateUrl,
            RegenerateBody(proof with { ClientProof = clientProof }), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [TestMethod]
    public async Task Garbage_Proofs_At_Recovery_Redemption_Do_Not_Spend_The_Owners_Recovery_Code_Budget()
    {
        // The endpoint is public: anyone who knows an email can send proofs for it. They must not be able to use
        // them to lock the owner out of recovery (3 code attempts per hour).
        var email = NewEmail();
        await RegisterTestUserAsync(email);

        for (var i = 0; i < 3; i++)
        {
            var garbage = await GetStepUpProofAsync(email, wrongPassword: true);
            var attempt = await Client.PostAsJsonAsync("/api/recovery/codes/redeem", Redeem(email, garbage), TestContext.CancellationToken);
            Assert.AreEqual(HttpStatusCode.Unauthorized, attempt.StatusCode);
        }

        var good = await GetStepUpProofAsync(email);
        var owner = await Client.PostAsJsonAsync("/api/recovery/codes/redeem",
            Redeem(email, good, TestDataHelper.TestRecoveryCodes[0]), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.OK, owner.StatusCode);
    }

    [TestMethod]
    public async Task Failed_Proofs_At_Recovery_Redemption_Are_Throttled_Per_Client()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);

        for (var i = 0; i < 5; i++)
        {
            var wrong = await GetStepUpProofAsync(email, wrongPassword: true);
            await Client.PostAsJsonAsync("/api/recovery/codes/redeem", Redeem(email, wrong), TestContext.CancellationToken);
        }

        // The same client is now throttled, even with the right password...
        var good = await GetStepUpProofAsync(email);
        var throttled = await Client.PostAsJsonAsync("/api/recovery/codes/redeem",
            Redeem(email, good, TestDataHelper.TestRecoveryCodes[0]), TestContext.CancellationToken);
        Assert.AreEqual((HttpStatusCode)429, throttled.StatusCode);

        // ...but the owner, connecting from somewhere else, is not.
        var fromElsewhere = new HttpRequestMessage(HttpMethod.Post, "/api/recovery/codes/redeem")
        {
            Content = JsonContent.Create(Redeem(email, await GetStepUpProofAsync(email), TestDataHelper.TestRecoveryCodes[0])),
        };
        fromElsewhere.Headers.Add("X-Forwarded-For", "203.0.113.77");
        var owner = await Client.SendAsync(fromElsewhere, TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, owner.StatusCode);
    }

    [TestMethod]
    public async Task An_Oversized_Proof_Is_Unauthorized_Without_Being_Decoded()
    {
        var email = NewEmail();
        var (_, client) = await RegisterTestUserAsync(email);
        var proof = await GetStepUpProofAsync(email);

        var response = await client.PostAsJsonAsync(RegenerateUrl,
            RegenerateBody(proof with { ClientProof = new string('A', 1_000_000) }), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    // --- Password change: recovery envelope and KDF ---

    [TestMethod]
    public async Task PasswordChange_Rotates_The_Recovery_Envelope_In_The_Same_Request()
    {
        var email = NewEmail();
        var (result, client) = await RegisterTestUserAsync(email);
        var proof = await GetStepUpProofAsync(email);

        var response = await client.PostAsJsonAsync(PasswordChangeUrl,
            PasswordChangeBody(proof), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        var envelopes = await RecoveryEnvelopesAsync(Guid.Parse(result.UserId));
        Assert.AreEqual(1, envelopes.Count(e => e.RevokedAt == null));
        Assert.AreEqual(1, envelopes.Count(e => e.RevokedAt != null));
    }

    [TestMethod]
    public async Task PasswordChange_Without_A_Recovery_Envelope_Is_Rejected_And_The_Proof_Stays_Usable()
    {
        // The recovery envelope is wrapped under a key derived from the password, so a change that left it
        // behind would silently break account recovery. It is required.
        var email = NewEmail();
        var (result, client) = await RegisterTestUserAsync(email);
        var proof = await GetStepUpProofAsync(email);

        var body = JsonSerializer.SerializeToNode(PasswordChangeBody(proof))!.AsObject();
        body.Remove("newRecoveryEnvelope");
        var rejected = await client.PostAsJsonAsync(PasswordChangeUrl, body, TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.BadRequest, rejected.StatusCode);

        // Nothing changed, and the proof was neither consumed nor counted as a failure.
        var envelopes = await RecoveryEnvelopesAsync(Guid.Parse(result.UserId));
        Assert.HasCount(1, envelopes);
        Assert.IsNull(envelopes[0].RevokedAt);
        var ok = await client.PostAsJsonAsync(PasswordChangeUrl, PasswordChangeBody(proof), TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, ok.StatusCode);
    }

    [TestMethod]
    public async Task PasswordChange_With_A_Weak_Kdf_Is_Rejected_And_The_Proof_Stays_Usable()
    {
        var email = NewEmail();
        var (_, client) = await RegisterTestUserAsync(email);
        var proof = await GetStepUpProofAsync(email);

        var weak = await client.PostAsJsonAsync(PasswordChangeUrl,
            PasswordChangeBody(proof, memoryMb: 1, iterations: 1, parallelism: 1), TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.BadRequest, weak.StatusCode);

        // Rejected before the proof was consumed or counted as a failure.
        var ok = await client.PostAsJsonAsync(PasswordChangeUrl, PasswordChangeBody(proof), TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, ok.StatusCode);
    }

    // --- Helpers ---

    private static object Redeem(string email, StepUpProofBody proof, string recoveryCode = "XXXXXXXXXX") =>
        new { email, recoveryCode, verifierProof = proof };

    private async Task<List<VaultKeyEnvelope>> RecoveryEnvelopesAsync(Guid userId)
    {
        var (scope, db) = GetDbContext();
        using (scope)
        {
            return await db.VaultKeyEnvelopes
                .Where(e => e.UserId == userId && e.EnvelopeType == EnvelopeType.Recovery)
                .ToListAsync(TestContext.CancellationToken);
        }
    }

    public TestContext TestContext { get; set; } = null!;
}
