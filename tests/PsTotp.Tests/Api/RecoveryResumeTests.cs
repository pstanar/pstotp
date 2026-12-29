using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Domain.Entities;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>A client that lost the session ID gets back into a running recovery with the code that started it.</summary>
[TestClass]
public class RecoveryResumeTests : IntegrationTestBase
{
    protected override Dictionary<string, string?> GetAdditionalConfig() => new()
    {
        ["Recovery:HoldPeriodHours"] = "24",
    };

    [TestMethod]
    public async Task The_Same_Code_Resumes_Without_Restarting_The_Hold()
    {
        var email = await RegisterAsync();
        var first = await StartRecoveryAsync(email);
        var before = await GetSessionAsync(first);

        var resumed = await StartRecoveryAsync(email);

        var after = await GetSessionAsync(resumed);
        Assert.AreEqual(before.ReleaseEarliestAt, after.ReleaseEarliestAt);
        Assert.AreEqual(before.ExpiresAt, after.ExpiresAt);
        Assert.AreEqual("pending", await GetMaterialStatusAsync(resumed));
        var (scope, db) = GetDbContext();
        using (scope)
        {
            Assert.AreEqual(1, await db.RecoveryCodes.CountAsync(
                c => c.UserId == after.UserId && c.UsedAt != null, TestContext.CancellationToken));
            Assert.IsTrue(await db.AuditEvents.AnyAsync(
                e => e.UserId == after.UserId && e.EventType == "recovery_session_resumed", TestContext.CancellationToken));
        }
    }

    /// <summary>Otherwise whoever holds the earlier ID would profit from the passkey check of the one who resumes.</summary>
    [TestMethod]
    public async Task Resuming_Retires_The_Earlier_Session_Id()
    {
        var email = await RegisterAsync();
        var first = await StartRecoveryAsync(email);

        var resumed = await StartRecoveryAsync(email);

        Assert.AreNotEqual(first, resumed);
        Assert.AreEqual(HttpStatusCode.NotFound, (await GetRecoveryMaterialAsync(first)).StatusCode);
    }

    [TestMethod]
    public async Task Resuming_Asks_For_The_Passkey_Again()
    {
        var email = await RegisterAsync();
        var first = await StartRecoveryAsync(email);
        await UpdateSessionAsync(first, s => { s.RequiresWebAuthn = true; s.WebAuthnCompleted = true; });

        var resumed = await StartRecoveryAsync(email);

        Assert.AreEqual("webauthn_required", await GetMaterialStatusAsync(resumed));
    }

    [TestMethod]
    public async Task Resuming_On_Another_Device_After_The_Release_Sets_Up_That_Device()
    {
        var email = await RegisterAsync();
        var first = await StartRecoveryAsync(email);
        await UpdateSessionAsync(first, s => s.ReleaseEarliestAt = DateTime.UtcNow.AddMinutes(-1));
        Assert.AreEqual("ready", await GetMaterialStatusAsync(first, NewDeviceKey()));
        var abandoned = (await GetSessionAsync(first)).ReplacementDeviceId;

        var resumed = await StartRecoveryAsync(email);
        var key = NewDeviceKey();
        Assert.AreEqual("ready", await GetMaterialStatusAsync(resumed, key));

        var deviceId = (await GetSessionAsync(resumed)).ReplacementDeviceId;
        var (scope, db) = GetDbContext();
        using (scope)
        {
            Assert.AreEqual(key, (await db.Devices.SingleAsync(d => d.Id == deviceId, TestContext.CancellationToken)).DevicePublicKey);
            Assert.AreEqual(DeviceStatus.Revoked, (await db.Devices.SingleAsync(d => d.Id == abandoned, TestContext.CancellationToken)).Status);
        }
    }

    [TestMethod]
    public async Task A_Different_Unused_Code_Is_Refused_And_Not_Spent()
    {
        var email = await RegisterAsync();
        var first = await StartRecoveryAsync(email);

        var response = await RedeemRecoveryCodeAsync(email, TestDataHelper.TestRecoveryCodes[1]);

        Assert.AreEqual(HttpStatusCode.Conflict, response.StatusCode);
        Assert.DoesNotContain(first.ToString(), await response.Content.ReadAsStringAsync(TestContext.CancellationToken));
        Assert.AreEqual("pending", await GetMaterialStatusAsync(first));
        var (scope, db) = GetDbContext();
        using (scope)
            Assert.AreEqual(1, await db.RecoveryCodes.CountAsync(
                c => c.User.Email == email && c.UsedAt != null, TestContext.CancellationToken));
    }

    /// <summary>The code it was started with is gone then, so the answer must not ask for it.</summary>
    [TestMethod]
    public async Task After_New_Codes_Were_Generated_The_Refusal_Does_Not_Ask_For_The_Old_One()
    {
        var email = NewEmail();
        var (result, _) = await RegisterTestUserAsync(email);
        await StartRecoveryAsync(email);
        var userId = Guid.Parse(result.UserId);
        var (scope, db) = GetDbContext();
        using (scope)
        {
            await db.RecoveryCodes.Where(c => c.UserId == userId).ExecuteUpdateAsync(
                s => s.SetProperty(c => c.ReplacedAt, DateTime.UtcNow), TestContext.CancellationToken);
            db.RecoveryCodes.Add(new RecoveryCode
            {
                Id = Guid.NewGuid(), UserId = userId, CodeHash = TestDataHelper.TestRecoveryCodeHashes[2], CreatedAt = DateTime.UtcNow,
            });
            await db.SaveChangesAsync(TestContext.CancellationToken);
        }

        var response = await RedeemRecoveryCodeAsync(email, TestDataHelper.TestRecoveryCodes[2]);

        Assert.AreEqual(HttpStatusCode.Conflict, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync(TestContext.CancellationToken);
        Assert.Contains("have been replaced", body);
        Assert.DoesNotContain("started with", body);
    }

    [TestMethod]
    public async Task A_Code_Spent_On_An_Earlier_Recovery_Does_Not_Resume()
    {
        var email = await RegisterAsync();
        await UpdateSessionAsync(await StartRecoveryAsync(email), s => s.Status = RecoverySessionStatus.Cancelled);
        var second = await StartRecoveryAsync(email, 1);

        var response = await RedeemRecoveryCodeAsync(email, TestDataHelper.TestRecoveryCodes[0]);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.AreEqual("pending", await GetMaterialStatusAsync(second));
    }

    [TestMethod]
    public async Task A_Spent_Code_Does_Not_Start_A_New_Recovery()
    {
        var email = await RegisterAsync();
        await UpdateSessionAsync(await StartRecoveryAsync(email), s => s.Status = RecoverySessionStatus.Cancelled);

        Assert.AreEqual(HttpStatusCode.BadRequest,
            (await RedeemRecoveryCodeAsync(email, TestDataHelper.TestRecoveryCodes[0])).StatusCode);
    }

    [TestMethod]
    public async Task The_Password_Is_Still_Needed_To_Resume()
    {
        var email = await RegisterAsync();
        var first = await StartRecoveryAsync(email);

        var response = await RedeemRecoveryCodeAsync(email, TestDataHelper.TestRecoveryCodes[0], wrongPassword: true);

        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.AreEqual("pending", await GetMaterialStatusAsync(first));
    }

    /// <summary>The answer tells whether a code is right, so guessing is limited here as at the start.</summary>
    [TestMethod]
    public async Task Guessing_The_Code_Of_A_Running_Recovery_Is_Rate_Limited()
    {
        var email = await RegisterAsync();
        await StartRecoveryAsync(email);

        HttpStatusCode last = default;
        for (var i = 0; i < 4; i++)
            last = (await RedeemRecoveryCodeAsync(email, "WRONGCODE" + i)).StatusCode;

        Assert.AreEqual(HttpStatusCode.TooManyRequests, last);
    }

    // --- Helpers ---

    private async Task<string> RegisterAsync()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        return email;
    }

    private async Task<string?> GetMaterialStatusAsync(Guid sessionId, string? deviceKey = null)
    {
        var response = await GetRecoveryMaterialAsync(sessionId, deviceKey);
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.CancellationToken)).GetProperty("status").GetString();
    }

    private async Task<RecoverySession> GetSessionAsync(Guid sessionId)
    {
        var (scope, db) = GetDbContext();
        using (scope)
            return await db.RecoverySessions.AsNoTracking().SingleAsync(s => s.Id == sessionId, TestContext.CancellationToken);
    }

    private async Task UpdateSessionAsync(Guid sessionId, Action<RecoverySession> change)
    {
        var (scope, db) = GetDbContext();
        using (scope)
        {
            change(await db.RecoverySessions.SingleAsync(s => s.Id == sessionId, TestContext.CancellationToken));
            await db.SaveChangesAsync(TestContext.CancellationToken);
        }
    }

    public TestContext TestContext { get; set; } = null!;
}
