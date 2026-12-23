using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Application.DTOs;
using PsTotp.Server.Api.EndPoints;
using PsTotp.Server.Domain.Entities;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>
/// The recovery envelope opens with the password it was made for, so it has to be replaced whenever the password is.
/// Accounts where that didn't happen are told at sign-in, until the envelope is renewed.
/// </summary>
[TestClass]
public class RecoveryOutdatedTests : IntegrationTestBase
{
    [TestMethod]
    public async Task A_Reset_Replaces_The_Recovery_Envelope()
    {
        var email = NewEmail();
        var (user, _) = await RegisterTestUserAsync(email);
        var body = PasswordResetBody(await VerifiedPasswordResetAsync(email));

        var response = await Client.PostAsJsonAsync("/api/auth/password/reset/complete", body, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        var active = await ActiveEnvelopeAsync(user.UserId, EnvelopeType.Recovery);
        Assert.AreEqual(body["newRecoveryEnvelope"]!["ciphertext"]!.GetValue<string>(), EnvelopeHelper.FromBytes(active.WrappedKeyPayload).Ciphertext);
        Assert.IsFalse(await RecoveryOutdatedAsync(user.UserId));
    }

    /// <summary>The check compares their dates, so it must not depend on which of the two is stored first.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task A_New_Password_Gives_Both_Envelopes_The_Same_Date(bool reset)
    {
        var email = NewEmail();
        var (user, client) = await RegisterTestUserAsync(email);

        var response = reset
            ? await Client.PostAsJsonAsync("/api/auth/password/reset/complete",
                PasswordResetBody(await VerifiedPasswordResetAsync(email)), TestContext.CancellationToken)
            : await client.PostAsJsonAsync("/api/account/password/change",
                PasswordChangeBody(await GetStepUpProofAsync(email)), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        Assert.AreEqual((await ActiveEnvelopeAsync(user.UserId, EnvelopeType.Password)).CreatedAt,
            (await ActiveEnvelopeAsync(user.UserId, EnvelopeType.Recovery)).CreatedAt);
    }

    [TestMethod]
    public async Task A_Reset_Without_A_Recovery_Envelope_Changes_Nothing()
    {
        var email = NewEmail();
        var (user, _) = await RegisterTestUserAsync(email);
        var before = (await ActiveEnvelopeAsync(user.UserId, EnvelopeType.Recovery)).Id;
        var sessionId = await VerifiedPasswordResetAsync(email);
        var body = PasswordResetBody(sessionId);
        body.Remove("newRecoveryEnvelope");

        var refused = await Client.PostAsJsonAsync("/api/auth/password/reset/complete", body, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.AreEqual(before, (await ActiveEnvelopeAsync(user.UserId, EnvelopeType.Recovery)).Id);
        await LoginTestUserAsync(email); // still the old password
        var retry = await Client.PostAsJsonAsync("/api/auth/password/reset/complete", PasswordResetBody(sessionId), TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, retry.StatusCode);
    }

    [TestMethod]
    public async Task A_New_Account_Is_Not_Outdated()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);

        Assert.IsFalse(await RecoveryOutdatedAtLoginAsync(email));
    }

    [TestMethod]
    public async Task An_Account_Reset_By_An_Older_Version_Is_Outdated_Until_The_Codes_Are_Regenerated()
    {
        var email = NewEmail();
        var (user, client) = await RegisterTestUserAsync(email);
        await ReplacePasswordEnvelopeOnlyAsync(user.UserId);
        Assert.IsTrue(await RecoveryOutdatedAtLoginAsync(email));

        var regenerate = await client.PostAsJsonAsync("/api/recovery/codes/regenerate",
            RegenerateBody(await GetStepUpProofAsync(email)), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.OK, regenerate.StatusCode);
        Assert.IsFalse(await RecoveryOutdatedAtLoginAsync(email));
    }

    [TestMethod]
    public async Task A_Password_Change_Renews_An_Outdated_Recovery_Envelope()
    {
        var email = NewEmail();
        var (user, client) = await RegisterTestUserAsync(email);
        await ReplacePasswordEnvelopeOnlyAsync(user.UserId);
        Assert.IsTrue(await RecoveryOutdatedAsync(user.UserId));

        var change = await client.PostAsJsonAsync("/api/account/password/change",
            PasswordChangeBody(await GetStepUpProofAsync(email)), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.OK, change.StatusCode);
        Assert.IsFalse(await RecoveryOutdatedAsync(user.UserId));
    }

    /// <summary>What a password reset did before it renewed the recovery envelope too.</summary>
    private async Task ReplacePasswordEnvelopeOnlyAsync(string userId)
    {
        var (scope, db) = GetDbContext();
        using (scope)
        {
            await EnvelopeHelper.ReplaceAsync(db, Guid.Parse(userId), EnvelopeType.Password,
                new EnvelopeDto(Convert.ToBase64String(new byte[48]), Convert.ToBase64String(new byte[12]), 1));
            await db.SaveChangesAsync(TestContext.CancellationToken);
        }
    }

    private async Task<VaultKeyEnvelope> ActiveEnvelopeAsync(string userId, EnvelopeType type)
    {
        var (scope, db) = GetDbContext();
        using (scope)
        {
            var id = Guid.Parse(userId);
            return await db.VaultKeyEnvelopes.AsNoTracking().SingleAsync(e =>
                e.UserId == id && e.EnvelopeType == type && e.RevokedAt == null, TestContext.CancellationToken);
        }
    }

    private async Task<bool> RecoveryOutdatedAsync(string userId)
    {
        var (scope, db) = GetDbContext();
        using (scope)
        {
            var id = Guid.Parse(userId);
            var device = await db.Devices.FirstAsync(d => d.UserId == id, TestContext.CancellationToken);
            return (await LoginHelper.GetLoginEnvelopes(db, id, device)).RecoveryOutdated;
        }
    }

    private async Task<bool> RecoveryOutdatedAtLoginAsync(string email)
    {
        var proof = await GetStepUpProofAsync(email);
        var response = await Client.PostAsJsonAsync("/api/auth/login/complete", proof, TestContext.CancellationToken);
        response.EnsureSuccessStatusCode();
        var login = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.CancellationToken);
        return login.GetProperty("envelopes").GetProperty("recoveryOutdated").GetBoolean();
    }

    public TestContext TestContext { get; set; } = null!;
}
