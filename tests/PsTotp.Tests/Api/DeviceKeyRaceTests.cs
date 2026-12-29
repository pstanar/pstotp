using System.Data.Common;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>Requests that change the same device at the same moment. The other request is played at a fixed point.</summary>
[TestClass]
public class DeviceKeyRaceTests : IntegrationTestBase
{
    private readonly OnceDuringTransaction _transactions = new();
    private readonly OnceBeforeSave _saves = new();
    private DbContextOptions<AppDbContext> _otherOptions = null!;

    protected override Dictionary<string, string?> GetAdditionalConfig() => new() { ["Recovery:HoldPeriodHours"] = "0" };

    protected override DbContextOptions<AppDbContext> ConfigureDatabase(DbContextOptions<AppDbContext> options)
    {
        _otherOptions = options;
        return new DbContextOptionsBuilder<AppDbContext>(options).AddInterceptors(_transactions, _saves).Options;
    }

    [TestMethod]
    public async Task A_Device_Rejected_During_Its_Approval_Stays_Rejected()
    {
        var email = NewEmail();
        var (_, owner) = await RegisterTestUserAsync(email);
        var deviceId = Guid.Parse((await LoginTestUserAsync(email, "Phone", NewDeviceKey())).Device.DeviceId);
        _transactions.BeforeStart = () => ChangeAsync(async db => (await db.Devices.SingleAsync(d => d.Id == deviceId)).Revoke());

        var response = await owner.PostAsJsonAsync($"/api/devices/{deviceId}/approve",
            new { deviceEnvelope = new { ciphertext = Convert.ToBase64String(new byte[48]), nonce = Convert.ToBase64String(new byte[12]), version = 1 } }, TestContext.CancellationToken);

        Assert.IsNull(_transactions.BeforeStart, "test precondition: the approval runs in a transaction");
        Assert.AreEqual(HttpStatusCode.NotFound, response.StatusCode);
        var (scope, database) = GetDbContext();
        using (scope)
        {
            Assert.AreEqual(DeviceStatus.Revoked, (await database.Devices.SingleAsync(d => d.Id == deviceId, TestContext.CancellationToken)).Status);
            Assert.IsFalse(await database.VaultKeyEnvelopes.AnyAsync(e => e.DeviceId == deviceId, TestContext.CancellationToken));
        }
    }

    [TestMethod]
    public async Task A_Recovery_Can_Go_On_After_Its_Device_Signed_In_At_The_Same_Time()
    {
        var email = NewEmail();
        var (registered, _) = await RegisterTestUserAsync(email);
        var sessionId = await StartRecoveryAsync(email);
        var key = NewDeviceKey();
        var userId = Guid.Parse(registered.UserId);
        var winner = NewDevice(userId, key);
        // The first one makes the save fail like the sign-in would, and the second is what the sign-in leaves behind.
        _saves.BeforeSave = db => db.Devices.Add(NewDevice(userId, key));
        _transactions.AfterRollback = () => ChangeAsync(db => { db.Devices.Add(winner); return Task.CompletedTask; });

        var first = await GetRecoveryMaterialAsync(sessionId, key);
        var second = await GetRecoveryMaterialAsync(sessionId, key);

        Assert.AreEqual(HttpStatusCode.Conflict, first.StatusCode);
        Assert.AreEqual(HttpStatusCode.OK, second.StatusCode);
        var body = await second.Content.ReadFromJsonAsync<JsonElement>(TestContext.CancellationToken);
        Assert.AreEqual("ready", body.GetProperty("status").GetString());
        Assert.AreEqual(winner.Id, body.GetProperty("replacementDeviceId").GetGuid());
    }

    // --- Helpers ---

    private async Task ChangeAsync(Func<AppDbContext, Task> change)
    {
        await using var db = new AppDbContext(_otherOptions);
        await change(db);
        await db.SaveChangesAsync();
    }

    private static Device NewDevice(Guid userId, string key) => new()
    {
        Id = Guid.NewGuid(), UserId = userId, DeviceName = "Phone", Platform = "test", ClientType = "mobile",
        Status = DeviceStatus.Pending, DevicePublicKey = key, ActiveKeyHash = DeviceKey.Hash(key), CreatedAt = DateTime.UtcNow,
    };

    private sealed class OnceDuringTransaction : DbTransactionInterceptor
    {
        public Func<Task>? BeforeStart { get; set; }
        public Func<Task>? AfterRollback { get; set; }

        public override async ValueTask<InterceptionResult<DbTransaction>> TransactionStartingAsync(DbConnection connection,
            TransactionStartingEventData eventData, InterceptionResult<DbTransaction> result, CancellationToken cancellationToken = default)
        {
            if (BeforeStart is { } action)
            {
                BeforeStart = null;
                await action();
            }
            return result;
        }

        public override async Task TransactionRolledBackAsync(DbTransaction transaction, TransactionEndEventData eventData,
            CancellationToken cancellationToken = default)
        {
            if (AfterRollback is { } action)
            {
                AfterRollback = null;
                await action();
            }
        }
    }

    private sealed class OnceBeforeSave : SaveChangesInterceptor
    {
        public Action<AppDbContext>? BeforeSave { get; set; }

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            var action = BeforeSave;
            BeforeSave = null;
            action?.Invoke((AppDbContext)eventData.Context!);
            return ValueTask.FromResult(result);
        }
    }

    public TestContext TestContext { get; set; } = null!;
}
