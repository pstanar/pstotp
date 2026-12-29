using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using PsTotp.Server.Api.EndPoints;
using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Application.DTOs;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>An account has one device per key, apart from revoked ones.</summary>
[TestClass]
public class DeviceKeyUniqueTests : IntegrationTestBase
{
    protected override Dictionary<string, string?> GetAdditionalConfig() => new() { ["Recovery:HoldPeriodHours"] = "0" };

    [TestMethod]
    public async Task The_Database_Refuses_A_Second_Active_Device_With_The_Same_Key()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        var (scope, db) = GetDbContext();
        using (scope)
        {
            var first = await db.Devices.SingleAsync(d => d.User.Email == email, TestContext.CancellationToken);
            Assert.AreEqual(DeviceKey.Hash(TestDataHelper.TestDevicePublicKey), first.ActiveKeyHash);
            db.Devices.Add(NewDevice(first.UserId, TestDataHelper.TestDevicePublicKey));

            await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync(TestContext.CancellationToken));
        }
    }

    [TestMethod]
    public async Task A_Revoked_Device_Gets_A_New_Pending_Row()
    {
        var email = NewEmail();
        var (_, owner) = await RegisterTestUserAsync(email);
        var key = NewDeviceKey();
        var first = await LoginTestUserAsync(email, "Phone", key);
        var rejected = await owner.PostAsync($"/api/devices/{first.Device.DeviceId}/reject", null, TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, rejected.StatusCode);

        var second = await LoginTestUserAsync(email, "Phone", key);

        Assert.AreNotEqual(first.Device.DeviceId, second.Device.DeviceId);
        Assert.AreEqual("pending", second.Device.Status);
        Assert.AreEqual(second.Device.DeviceId, (await LoginTestUserAsync(email, "Phone", key)).Device.DeviceId);
    }

    /// <summary>Another request registers the device between this one's look and its save.</summary>
    [TestMethod]
    public async Task Two_Simultaneous_First_Sign_Ins_Leave_One_Device()
    {
        using var database = new TestDatabase(sqliteFile: true);
        await using var other = new AppDbContext(database.Options);
        TestDatabase.CreateSchema(other);
        var user = new User
        {
            Id = Guid.NewGuid(), Email = NewEmail(), PasswordVerifier = [1], PasswordKdfConfig = "{}",
            CreatedAt = DateTime.UtcNow, UpdatedAt = DateTime.UtcNow,
        };
        other.Users.Add(user);
        await other.SaveChangesAsync(TestContext.CancellationToken);
        var winner = NewDevice(user.Id, NewDeviceKey());
        await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>(database.Options)
            .AddInterceptors(new BeforeFirstSave(async () =>
            {
                other.Devices.Add(winner);
                await other.SaveChangesAsync();
            })).Options);

        // A sign-in has changes of its own at this point.
        var signedInAt = new DateTime(2026, 5, 1, 0, 0, 0, DateTimeKind.Utc);
        (await db.Users.SingleAsync(TestContext.CancellationToken)).LastLoginAt = signedInAt;

        var device = await LoginHelper.MatchOrCreateDevice(db, user.Id,
            new DeviceDto("Phone", "test", "mobile", winner.DevicePublicKey!));
        await db.SaveChangesAsync(TestContext.CancellationToken);

        Assert.AreEqual(winner.Id, device.Id);
        Assert.AreEqual(1, await db.Devices.CountAsync(TestContext.CancellationToken));
        Assert.AreEqual(signedInAt, await db.Users.Select(u => u.LastLoginAt).SingleAsync(TestContext.CancellationToken));
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task Recovery_On_An_Approved_Device_Keeps_Its_Row(bool cancelled)
    {
        var email = NewEmail();
        var (registered, owner) = await RegisterTestUserAsync(email);
        var sessionId = await StartRecoveryAsync(email);

        var material = await GetRecoveryMaterialAsync(sessionId, TestDataHelper.TestDevicePublicKey);
        var body = await material.Content.ReadFromJsonAsync<JsonElement>(TestContext.CancellationToken);
        Assert.AreEqual(registered.DeviceId, body.GetProperty("replacementDeviceId").GetString());
        if (cancelled)
        {
            var cancel = await owner.PostAsync($"/api/recovery/session/{sessionId}/cancel", null, TestContext.CancellationToken);
            Assert.AreEqual(HttpStatusCode.OK, cancel.StatusCode);
        }

        var login = await LoginTestUserAsync(email);
        Assert.AreEqual(registered.DeviceId, login.Device.DeviceId);
        Assert.AreEqual("approved", login.Device.Status);
    }

    private static Device NewDevice(Guid userId, string key) => new()
    {
        Id = Guid.NewGuid(), UserId = userId, DeviceName = "Phone", Platform = "test", ClientType = "mobile",
        Status = DeviceStatus.Pending, DevicePublicKey = key, ActiveKeyHash = DeviceKey.Hash(key), CreatedAt = DateTime.UtcNow,
    };

    private sealed class BeforeFirstSave(Func<Task> action) : SaveChangesInterceptor
    {
        private bool _done;

        public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            if (!_done)
            {
                _done = true;
                await action();
            }
            return result;
        }
    }

    public TestContext TestContext { get; set; } = null!;
}
