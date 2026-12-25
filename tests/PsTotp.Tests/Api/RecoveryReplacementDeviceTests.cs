using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Services;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>The device a recovery sets up counts only once the recovery is completed.</summary>
[TestClass]
public class RecoveryReplacementDeviceTests : IntegrationTestBase
{
    protected override Dictionary<string, string?> GetAdditionalConfig() => new()
    {
        ["Admins:0"] = "admin@example.com",
        ["Recovery:HoldPeriodHours"] = "0",
    };

    [TestMethod]
    public async Task Completing_A_Recovery_Approves_The_Device()
    {
        var recovery = await StartAsync();
        Assert.AreEqual("pending", (await LoginTestUserAsync(recovery.Email, "Phone", recovery.DeviceKey)).Device.Status);

        Assert.AreEqual(HttpStatusCode.OK, (await CompleteAsync(recovery)).StatusCode);

        var login = await LoginTestUserAsync(recovery.Email, "Phone", recovery.DeviceKey);
        Assert.AreEqual("approved", login.Device.Status);
        Assert.IsNotNull(login.Envelopes?.Device);
        Assert.AreEqual(HttpStatusCode.NotFound, (await CompleteAsync(recovery)).StatusCode, "A recovery completes once");
    }

    /// <summary>A recovery keeps the password, so the client has to be told that it still has to be replaced.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task Completing_A_Recovery_Reports_A_Forced_Reset_That_Remains(bool forced)
    {
        var recovery = await StartAsync();
        var (scope, db) = GetDbContext();
        using (scope)
            await db.Users.Where(u => u.Id == recovery.UserId).ExecuteUpdateAsync(
                s => s.SetProperty(u => u.ForcePasswordReset, forced), TestContext.CancellationToken);

        var response = await CompleteAsync(recovery);

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.CancellationToken);
        Assert.AreEqual(forced, body.GetProperty("forcePasswordReset").GetBoolean());
    }

    [TestMethod]
    public async Task Recovery_Approves_The_Row_Left_By_An_Earlier_Sign_In_From_The_Same_Device()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        var key = NewDeviceKey();
        var before = await LoginTestUserAsync(email, "Phone", key);

        var recovery = await StartAsync(email, key);
        Assert.AreEqual(HttpStatusCode.OK, (await CompleteAsync(recovery)).StatusCode);

        var after = await LoginTestUserAsync(email, "Phone", key);
        Assert.AreEqual(before.Device.DeviceId, after.Device.DeviceId);
        Assert.AreEqual("approved", after.Device.Status);
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task Cancelling_After_The_Material_Was_Released_Revokes_The_Device(bool byAdmin)
    {
        var recovery = await StartAsync();

        var response = await CancelAsync(recovery, byAdmin);

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        Assert.AreEqual(DeviceStatus.Revoked, await GetDeviceStatusAsync(recovery));
        Assert.AreEqual(HttpStatusCode.NotFound, (await CompleteAsync(recovery)).StatusCode);
        Assert.AreEqual(HttpStatusCode.NotFound, (await GetMaterialAsync(recovery.SessionId, recovery.DeviceKey)).StatusCode);
        var login = await LoginTestUserAsync(recovery.Email, "Phone", recovery.DeviceKey);
        Assert.AreEqual("pending", login.Device.Status);
        Assert.IsNull(login.Envelopes);
    }

    [TestMethod]
    public async Task Cancelling_Revokes_A_Device_That_An_Older_Server_Approved_On_Release()
    {
        var recovery = await StartAsync();
        await SetDeviceStatusAsync(recovery, DeviceStatus.Approved);

        await CancelAsync(recovery, byAdmin: false);

        Assert.AreEqual(DeviceStatus.Revoked, await GetDeviceStatusAsync(recovery));
    }

    [TestMethod]
    public async Task Cancelling_Keeps_A_Device_That_The_Owner_Approved_Meanwhile()
    {
        var recovery = await StartAsync();
        await ApproveAsync(recovery);

        Assert.AreEqual(HttpStatusCode.OK, (await CancelAsync(recovery, byAdmin: false)).StatusCode);

        Assert.AreEqual(DeviceStatus.Approved, await GetDeviceStatusAsync(recovery));
    }

    [TestMethod]
    public async Task Completing_After_The_Owner_Approved_The_Device_Leaves_One_Active_Envelope()
    {
        var recovery = await StartAsync();
        await ApproveAsync(recovery);

        Assert.AreEqual(HttpStatusCode.OK, (await CompleteAsync(recovery)).StatusCode);

        var (scope, db) = GetDbContext();
        using (scope)
            Assert.AreEqual(1, await db.VaultKeyEnvelopes.CountAsync(
                e => e.DeviceId == recovery.DeviceId && e.RevokedAt == null, TestContext.CancellationToken));
    }

    [TestMethod]
    [DataRow("reject")]
    [DataRow("revoke")]
    public async Task Turning_The_Device_Down_Cancels_The_Recovery(string action)
    {
        var recovery = await StartAsync();
        if (action == "revoke") await ApproveAsync(recovery);
        var response = await recovery.Owner.PostAsync($"/api/devices/{recovery.DeviceId}/{action}", null, TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);

        Assert.AreEqual(HttpStatusCode.NotFound, (await GetMaterialAsync(recovery.SessionId, recovery.DeviceKey)).StatusCode);
        Assert.AreEqual(HttpStatusCode.NotFound, (await CompleteAsync(recovery)).StatusCode);
        Assert.AreEqual(DeviceStatus.Revoked, await GetDeviceStatusAsync(recovery));
        Assert.AreEqual(RecoverySessionStatus.Cancelled, await GetSessionStatusAsync(recovery));
        await StartAsync(recovery.Email, codeIndex: 1); // the owner can start over at once
    }

    [TestMethod]
    public async Task An_Expired_Recovery_Cannot_Be_Completed()
    {
        var recovery = await StartAsync();
        await ExpireAsync(recovery);

        Assert.AreEqual(HttpStatusCode.NotFound, (await CompleteAsync(recovery)).StatusCode);
        Assert.AreEqual(DeviceStatus.Pending, await GetDeviceStatusAsync(recovery));
    }

    [TestMethod]
    public async Task Cleanup_Expires_A_Released_Recovery_And_Revokes_Its_Device()
    {
        var expired = await StartAsync();
        await ExpireAsync(expired);
        var running = await StartAsync();

        await CleanupAsync();

        Assert.AreEqual(RecoverySessionStatus.Expired, await GetSessionStatusAsync(expired));
        Assert.AreEqual(DeviceStatus.Revoked, await GetDeviceStatusAsync(expired));
        Assert.AreEqual(RecoverySessionStatus.Ready, await GetSessionStatusAsync(running));
        Assert.AreEqual(DeviceStatus.Pending, await GetDeviceStatusAsync(running));
    }

    [TestMethod]
    public async Task Cleanup_Keeps_The_Device_When_A_Newer_Recovery_Uses_It()
    {
        var expired = await StartAsync();
        await ExpireAsync(expired);
        var retry = await StartAsync(expired.Email, expired.DeviceKey, codeIndex: 1);
        Assert.AreEqual(expired.DeviceId, retry.DeviceId);

        await CleanupAsync();

        Assert.AreEqual(HttpStatusCode.OK, (await CompleteAsync(retry)).StatusCode);
    }

    // --- Helpers ---

    private sealed record Recovery(string Email, Guid UserId, HttpClient Owner, Guid SessionId, Guid DeviceId, string DeviceKey);

    private readonly Dictionary<string, (Guid UserId, HttpClient Owner)> _accounts = [];

    private static string NewDeviceKey() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(65));

    /// <summary>Redeems a code and fetches the material: a recovery that only has to be completed.</summary>
    private async Task<Recovery> StartAsync(string? email = null, string? deviceKey = null, int codeIndex = 0)
    {
        email ??= NewEmail();
        deviceKey ??= NewDeviceKey();
        if (!_accounts.TryGetValue(email, out var account))
        {
            var (scope, db) = GetDbContext();
            using (scope)
            {
                var existing = await db.Users.Where(u => u.Email == email)
                    .Select(u => new { u.Id, DeviceId = u.Devices.First(d => d.Status == DeviceStatus.Approved).Id })
                    .FirstOrDefaultAsync(TestContext.CancellationToken);
                if (existing is not null)
                    account = (existing.Id, CreateAuthenticatedClient(existing.Id, email, existing.DeviceId));
            }
            if (account.Owner is null)
            {
                var (registered, owner) = await RegisterTestUserAsync(email);
                account = (Guid.Parse(registered.UserId), owner);
            }
            _accounts[email] = account;
        }

        var redeem = await Client.PostAsJsonAsync("/api/recovery/codes/redeem", new
        {
            email,
            recoveryCode = TestDataHelper.TestRecoveryCodes[codeIndex],
            verifierProof = await GetStepUpProofAsync(email),
        }, TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, redeem.StatusCode);
        var sessionId = (await redeem.Content.ReadFromJsonAsync<JsonElement>(TestContext.CancellationToken))
            .GetProperty("recoverySessionId").GetGuid();

        var material = await GetMaterialAsync(sessionId, deviceKey);
        Assert.AreEqual(HttpStatusCode.OK, material.StatusCode);
        var body = await material.Content.ReadFromJsonAsync<JsonElement>(TestContext.CancellationToken);
        Assert.AreEqual("ready", body.GetProperty("status").GetString());
        return new Recovery(email, account.UserId, account.Owner, sessionId, body.GetProperty("replacementDeviceId").GetGuid(), deviceKey);
    }

    private Task<HttpResponseMessage> GetMaterialAsync(Guid sessionId, string deviceKey) =>
        Client.PostAsJsonAsync($"/api/recovery/session/{sessionId}/material", new
        {
            replacementDevice = new { deviceName = "Phone", platform = "test", clientType = "mobile", devicePublicKey = deviceKey },
        }, TestContext.CancellationToken);

    private Task<HttpResponseMessage> CompleteAsync(Recovery recovery) =>
        Client.PostAsJsonAsync($"/api/recovery/session/{recovery.SessionId}/complete", new
        {
            replacementDeviceId = recovery.DeviceId,
            deviceEnvelope = NewEnvelope(),
            rotatedRecovery = new
            {
                recoveryEnvelopeCiphertext = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)),
                recoveryEnvelopeNonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(12)),
                recoveryEnvelopeVersion = 1,
                recoveryCodeHashes = TestDataHelper.TestRecoveryCodeHashes,
            },
        }, TestContext.CancellationToken);

    private async Task<HttpResponseMessage> CancelAsync(Recovery recovery, bool byAdmin)
    {
        if (!byAdmin)
            return await recovery.Owner.PostAsync($"/api/recovery/session/{recovery.SessionId}/cancel", null, TestContext.CancellationToken);
        var (admin, _) = await RegisterAdminAsync();
        return await admin.PostAsync($"/api/admin/users/{recovery.UserId}/recovery-sessions/{recovery.SessionId}/cancel",
            null, TestContext.CancellationToken);
    }

    private async Task ApproveAsync(Recovery recovery)
    {
        var response = await recovery.Owner.PostAsJsonAsync($"/api/devices/{recovery.DeviceId}/approve",
            new { approvalRequestId = recovery.DeviceId, deviceEnvelope = NewEnvelope() }, TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
    }

    private static object NewEnvelope() => new
    {
        ciphertext = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)),
        nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(12)),
        version = 1,
    };

    private async Task ExpireAsync(Recovery recovery)
    {
        var (scope, db) = GetDbContext();
        using (scope)
            await db.RecoverySessions.Where(s => s.Id == recovery.SessionId).ExecuteUpdateAsync(
                s => s.SetProperty(x => x.ExpiresAt, DateTime.UtcNow.AddDays(-20)), TestContext.CancellationToken);
    }

    private async Task SetDeviceStatusAsync(Recovery recovery, DeviceStatus status)
    {
        var (scope, db) = GetDbContext();
        using (scope)
            await db.Devices.Where(d => d.Id == recovery.DeviceId).ExecuteUpdateAsync(
                s => s.SetProperty(d => d.Status, status), TestContext.CancellationToken);
    }

    private async Task<DeviceStatus> GetDeviceStatusAsync(Recovery recovery)
    {
        var (scope, db) = GetDbContext();
        using (scope)
            return await db.Devices.Where(d => d.Id == recovery.DeviceId).Select(d => d.Status).SingleAsync(TestContext.CancellationToken);
    }

    private async Task<RecoverySessionStatus> GetSessionStatusAsync(Recovery recovery)
    {
        var (scope, db) = GetDbContext();
        using (scope)
            return await db.RecoverySessions.Where(s => s.Id == recovery.SessionId).Select(s => s.Status).SingleAsync(TestContext.CancellationToken);
    }

    private async Task CleanupAsync()
    {
        var (scope, _) = GetDbContext();
        using (scope)
        {
            using var service = new SessionCleanupService(
                scope.ServiceProvider.GetRequiredService<IServiceScopeFactory>(), NullLogger<SessionCleanupService>.Instance);
            await service.CleanupAsync(TestContext.CancellationToken);
        }
    }

    public TestContext TestContext { get; set; } = null!;
}
