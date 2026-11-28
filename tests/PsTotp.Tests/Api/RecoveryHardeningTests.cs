using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Domain.Entities;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

[TestClass]
public class RecoveryHardeningTests : IntegrationTestBase
{
    protected override Dictionary<string, string?> GetAdditionalConfig() => new()
    {
        ["Recovery:HoldPeriodHours"] = "24",
    };

    // --- Recovery Code Regeneration ---

    [TestMethod]
    public async Task Regenerate_Recovery_Codes_Replaces_Old_Codes()
    {
        var email = NewEmail();
        var (result, authedClient) = await RegisterTestUserAsync(email);

        var proof = await GetStepUpProofAsync(email);

        var response = await authedClient.PostAsJsonAsync("/api/recovery/codes/regenerate", RegenerateBody(proof));

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);

        // Verify old codes are replaced and new codes exist
        var (scope, db) = GetDbContext();
        using (scope)
        {
            var userId = Guid.Parse(result.UserId);
            var activeCodes = await db.RecoveryCodes
                .Where(c => c.UserId == userId && c.ReplacedAt == null)
                .ToListAsync();
            Assert.HasCount(8, activeCodes);

            var replacedCodes = await db.RecoveryCodes
                .Where(c => c.UserId == userId && c.ReplacedAt != null)
                .ToListAsync();
            Assert.HasCount(8, replacedCodes);
        }
    }

    [TestMethod]
    public async Task Regenerate_Recovery_Codes_Rotates_Recovery_Envelope()
    {
        var email = NewEmail();
        var (result, authedClient) = await RegisterTestUserAsync(email);

        var proof = await GetStepUpProofAsync(email);

        var response = await authedClient.PostAsJsonAsync("/api/recovery/codes/regenerate", RegenerateBody(proof));

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);

        var (scope, db) = GetDbContext();
        using (scope)
        {
            var userId = Guid.Parse(result.UserId);
            var activeEnvelopes = await db.VaultKeyEnvelopes
                .Where(e => e.UserId == userId && e.EnvelopeType == EnvelopeType.Recovery && e.RevokedAt == null)
                .ToListAsync();
            Assert.HasCount(1, activeEnvelopes);

            var revokedEnvelopes = await db.VaultKeyEnvelopes
                .Where(e => e.UserId == userId && e.EnvelopeType == EnvelopeType.Recovery && e.RevokedAt != null)
                .ToListAsync();
            Assert.HasCount(1, revokedEnvelopes);
        }
    }

    [TestMethod]
    public async Task Regenerate_Recovery_Codes_With_Missing_Device_Row_Returns_401()
    {
        // Fake JWT pointing at a user/device that doesn't exist in the DB
        // (stale cookie against a deleted account / fresh DB). Endpoints
        // under AuthoriseCallerDevice must return 401 so the SPA bounces
        // to login; 403 would be a misleading "you don't have permission"
        // message for what is really an invalid session.
        var fakeClient = CreateAuthenticatedClient(Guid.NewGuid(), "fake@example.com", Guid.NewGuid());

        var response = await fakeClient.PostAsJsonAsync("/api/recovery/codes/regenerate", new
        {
            rotatedRecovery = new
            {
                recoveryEnvelopeCiphertext = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)),
                recoveryEnvelopeNonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(12)),
                recoveryEnvelopeVersion = 1,
                recoveryCodeHashes = new[] { "hash1", "hash2" },
            },
        });

        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
        fakeClient.Dispose();
    }

    [TestMethod]
    public async Task Regenerate_Recovery_Codes_With_Wrong_Password_Proof_Returns_401_And_Changes_Nothing()
    {
        var email = NewEmail();
        var (result, authedClient) = await RegisterTestUserAsync(email);
        var proof = await GetStepUpProofAsync(email, wrongPassword: true);

        var response = await authedClient.PostAsJsonAsync("/api/recovery/codes/regenerate",
            RegenerateBody(proof), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
        await AssertRecoveryUntouchedAsync(Guid.Parse(result.UserId));
    }

    [TestMethod]
    public async Task Regenerate_Recovery_Codes_Without_Proof_Is_Rejected_And_Changes_Nothing()
    {
        var email = NewEmail();
        var (result, authedClient) = await RegisterTestUserAsync(email);

        var response = await authedClient.PostAsJsonAsync("/api/recovery/codes/regenerate",
            RegenerateBody(null), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
        await AssertRecoveryUntouchedAsync(Guid.Parse(result.UserId));
    }

    [TestMethod]
    public async Task Regenerate_Recovery_Codes_Proof_Cannot_Be_Reused()
    {
        var email = NewEmail();
        var (_, authedClient) = await RegisterTestUserAsync(email);
        var proof = await GetStepUpProofAsync(email);

        var first = await authedClient.PostAsJsonAsync("/api/recovery/codes/regenerate",
            RegenerateBody(proof), TestContext.CancellationToken);
        var second = await authedClient.PostAsJsonAsync("/api/recovery/codes/regenerate",
            RegenerateBody(proof), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.OK, first.StatusCode);
        Assert.AreEqual(HttpStatusCode.Unauthorized, second.StatusCode);
    }

    [TestMethod]
    public async Task Regenerate_Recovery_Codes_Without_New_Hashes_Is_Rejected()
    {
        var email = NewEmail();
        var (result, authedClient) = await RegisterTestUserAsync(email);
        var proof = await GetStepUpProofAsync(email);

        var response = await authedClient.PostAsJsonAsync("/api/recovery/codes/regenerate",
            RegenerateBody(proof, new List<string>()), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
        await AssertRecoveryUntouchedAsync(Guid.Parse(result.UserId));
    }

    // --- Helpers ---

    // --- Recovery Session Cancellation ---

    [TestMethod]
    public async Task Cancel_Recovery_Session_During_Hold_Period()
    {
        var email = NewEmail();
        var (_, authedClient) = await RegisterTestUserAsync(email);

        // Start a recovery session
        var sessionId = await StartRecoverySession(email);

        // Cancel it from the authenticated (approved) device
        var cancelResponse = await authedClient.PostAsJsonAsync(
            $"/api/recovery/session/{sessionId}/cancel", new { });

        Assert.AreEqual(HttpStatusCode.OK, cancelResponse.StatusCode);

        // Verify session is cancelled
        var (scope, db) = GetDbContext();
        using (scope)
        {
            var session = await db.RecoverySessions.FirstAsync(s => s.Id == Guid.Parse(sessionId));
            Assert.AreEqual(RecoverySessionStatus.Cancelled, session.Status);
            Assert.IsNotNull(session.CancelledAt);
        }
    }

    [TestMethod]
    public async Task Cancelled_Session_Material_Returns_NotFound()
    {
        var email = NewEmail();
        var (_, authedClient) = await RegisterTestUserAsync(email);

        var sessionId = await StartRecoverySession(email);

        // Cancel
        var cancelResponse = await authedClient.PostAsJsonAsync(
            $"/api/recovery/session/{sessionId}/cancel", new { });
        Assert.AreEqual(HttpStatusCode.OK, cancelResponse.StatusCode);

        // Try to get material → should fail
        var materialResponse = await Client.PostAsJsonAsync($"/api/recovery/session/{sessionId}/material", new
        {
            replacementDevice = new { deviceName = "Recovery Device", platform = "test", clientType = "mobile", devicePublicKey = "" },
        });

        Assert.AreEqual(HttpStatusCode.NotFound, materialResponse.StatusCode);
    }

    [TestMethod]
    public async Task Cancel_With_Missing_Device_Row_Returns_401()
    {
        // Same as Regenerate_Recovery_Codes_With_Missing_Device_Row_Returns_401:
        // fabricated JWT pointing at no real device row → 401 from
        // AuthoriseCallerDevice, not the old opaque 403.
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        var sessionId = await StartRecoverySession(email);

        var fakeClient = CreateAuthenticatedClient(Guid.NewGuid(), email, Guid.NewGuid());
        var response = await fakeClient.PostAsJsonAsync(
            $"/api/recovery/session/{sessionId}/cancel", new { });

        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
        fakeClient.Dispose();
    }

    // --- Active Session Limit ---

    [TestMethod]
    public async Task Cannot_Start_Second_Recovery_While_One_Is_Active()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);

        // Start first recovery session
        await StartRecoverySession(email);

        // Try to start a second one
        var challengeResp = await Client.PostAsJsonAsync("/api/auth/login",
            TestDataHelper.CreateLoginRequest(email));
        var challenge = await challengeResp.Content.ReadFromJsonAsync<LoginChallengeResult>(JsonOptions);
        var nonce = Convert.FromBase64String(challenge!.Challenge.Nonce);
        var proof = TestDataHelper.ComputeClientProof(nonce, Guid.Parse(challenge.LoginSessionId));

        var redeemResponse = await Client.PostAsJsonAsync("/api/recovery/codes/redeem", new
        {
            email,
            recoveryCode = TestDataHelper.TestRecoveryCodes[1],
            verifierProof = new { loginSessionId = challenge.LoginSessionId, clientProof = proof },
        });

        Assert.AreEqual(HttpStatusCode.Conflict, redeemResponse.StatusCode);
    }

    [TestMethod]
    public async Task Can_Start_Recovery_After_Cancelling_Previous()
    {
        var email = NewEmail();
        var (_, authedClient) = await RegisterTestUserAsync(email);

        var sessionId = await StartRecoverySession(email);

        // Cancel first session
        var cancelResponse = await authedClient.PostAsJsonAsync(
            $"/api/recovery/session/{sessionId}/cancel", new { });
        Assert.AreEqual(HttpStatusCode.OK, cancelResponse.StatusCode);

        // Start a new recovery session — should succeed
        var newSessionId = await StartRecoverySession(email, 1);
        Assert.IsNotNull(newSessionId);
        Assert.AreNotEqual(sessionId, newSessionId);
    }

    // --- Helper ---

    private async Task<string> StartRecoverySession(string email, int codeIndex = 0)
    {
        var challengeResp = await Client.PostAsJsonAsync("/api/auth/login",
            TestDataHelper.CreateLoginRequest(email));
        var challenge = await challengeResp.Content.ReadFromJsonAsync<LoginChallengeResult>(JsonOptions);
        var nonce = Convert.FromBase64String(challenge!.Challenge.Nonce);
        var proof = TestDataHelper.ComputeClientProof(nonce, Guid.Parse(challenge.LoginSessionId));

        var redeemResponse = await Client.PostAsJsonAsync("/api/recovery/codes/redeem", new
        {
            email,
            recoveryCode = TestDataHelper.TestRecoveryCodes[codeIndex],
            verifierProof = new { loginSessionId = challenge.LoginSessionId, clientProof = proof },
        });

        Assert.AreEqual(HttpStatusCode.OK, redeemResponse.StatusCode,
            $"Recovery redeem failed with {redeemResponse.StatusCode}");
        var redeemResult = await redeemResponse.Content.ReadFromJsonAsync<JsonElement>();
        return redeemResult.GetProperty("recoverySessionId").GetString()!;
    }

    public TestContext TestContext { get; set; } = null!;
}
