using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Tests.Infrastructure;

/// <summary>Devices from before the key hash existed: they get one, and only one device per key stays.</summary>
[TestClass]
public class DeviceKeyUpgradeTests
{
    private static readonly DateTime Start = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private readonly string _key = TestDeviceKeys.New();
    private TestDatabase _database = null!;
    private AppDbContext _db = null!;
    private Guid _userId;

    [TestInitialize]
    public async Task Setup()
    {
        _database = new TestDatabase();
        _db = new AppDbContext(_database.Options);
        TestDatabase.CreateSchema(_db);
        _userId = await AddUserAsync("user@example.com");
    }

    [TestCleanup]
    public void Cleanup()
    {
        _db.Dispose();
        _database.Dispose();
    }

    [TestMethod]
    public async Task Keeps_The_Approved_Row_Over_A_Newer_Pending_One()
    {
        var approved = AddDevice(DeviceStatus.Approved, day: 1);
        var pending = AddDevice(DeviceStatus.Pending, day: 5);

        Assert.AreEqual(1, await UpgradeAsync());

        await AssertKeptAsync(approved);
        await AssertRevokedAsync(pending);
    }

    [TestMethod]
    public async Task Keeps_The_Approved_Row_Seen_Last()
    {
        var seenLast = AddDevice(DeviceStatus.Approved, day: 1, seenDay: 9);
        var newer = AddDevice(DeviceStatus.Approved, day: 5, seenDay: 6);
        var token = AddToken(newer);
        var keptToken = AddToken(seenLast);
        AddEnvelope(seenLast, day: 1);
        var envelope = AddEnvelope(newer, day: 5);

        Assert.AreEqual(1, await UpgradeAsync());

        await AssertKeptAsync(seenLast);
        await AssertRevokedAsync(newer);
        Assert.IsNotNull((await _db.RefreshTokens.SingleAsync(t => t.Id == token, Ct)).RevokedAt);
        Assert.IsNull((await _db.RefreshTokens.SingleAsync(t => t.Id == keptToken, Ct)).RevokedAt);
        Assert.IsNotNull((await _db.VaultKeyEnvelopes.SingleAsync(e => e.Id == envelope, Ct)).RevokedAt);
    }

    [TestMethod]
    public async Task Keeps_The_Newest_Row_If_They_Were_Seen_At_The_Same_Time()
    {
        var older = AddDevice(DeviceStatus.Approved, day: 1, seenDay: 9);
        var newer = AddDevice(DeviceStatus.Approved, day: 5, seenDay: 9);

        Assert.AreEqual(1, await UpgradeAsync());

        await AssertKeptAsync(newer);
        await AssertRevokedAsync(older);
    }

    [TestMethod]
    public async Task The_Kept_Row_Takes_Over_The_Newest_Envelope_If_It_Has_None()
    {
        var kept = AddDevice(DeviceStatus.Approved, day: 1, seenDay: 9);
        var oldEnvelope = AddEnvelope(AddDevice(DeviceStatus.Approved, day: 2), day: 2);
        var newEnvelope = AddEnvelope(AddDevice(DeviceStatus.Approved, day: 3), day: 3);

        Assert.AreEqual(2, await UpgradeAsync());

        var moved = await _db.VaultKeyEnvelopes.SingleAsync(e => e.Id == newEnvelope, Ct);
        Assert.AreEqual(kept, moved.DeviceId);
        Assert.IsNull(moved.RevokedAt);
        Assert.IsNotNull((await _db.VaultKeyEnvelopes.SingleAsync(e => e.Id == oldEnvelope, Ct)).RevokedAt);
    }

    [TestMethod]
    [DataRow(RecoverySessionStatus.Pending, true)]
    [DataRow(RecoverySessionStatus.Ready, true)]
    [DataRow(RecoverySessionStatus.Completed, false)]
    public async Task An_Unfinished_Recovery_Points_At_The_Kept_Row(RecoverySessionStatus status, bool moves)
    {
        var kept = AddDevice(DeviceStatus.Approved, day: 1);
        var duplicate = AddDevice(DeviceStatus.Pending, day: 2);
        _db.RecoverySessions.Add(new RecoverySession
        {
            Id = Guid.NewGuid(), UserId = _userId, Status = status, CreatedAt = Start,
            ReleaseEarliestAt = Start, ExpiresAt = Start.AddDays(30), ReplacementDeviceId = duplicate,
        });

        await UpgradeAsync();

        Assert.AreEqual(moves ? kept : duplicate, (await _db.RecoverySessions.SingleAsync(Ct)).ReplacementDeviceId);
    }

    [TestMethod]
    public async Task Writes_One_Audit_Event_Per_Duplicate()
    {
        AddDevice(DeviceStatus.Approved, day: 1);
        var duplicates = new[] { AddDevice(DeviceStatus.Pending, day: 2), AddDevice(DeviceStatus.Pending, day: 3) };

        await UpgradeAsync();

        var events = await _db.AuditEvents.ToListAsync(Ct);
        CollectionAssert.AreEquivalent(duplicates, events.Select(e => e.DeviceId!.Value).ToArray());
        foreach (var e in events)
        {
            Assert.AreEqual(PsTotp.Server.Api.AuditEvents.DeviceRevoked, e.EventType);
            StringAssert.Contains(e.EventData, "\"duplicate\"");
        }
    }

    /// <summary>A device that signed in between two upgrades already has the hash that the kept one takes.</summary>
    [TestMethod]
    public async Task The_Kept_Row_Takes_The_Hash_From_A_Duplicate()
    {
        var approved = AddDevice(DeviceStatus.Approved, day: 1);
        var pending = AddDevice(DeviceStatus.Pending, day: 5, hash: DeviceKey.Hash(_key));

        Assert.AreEqual(1, await UpgradeAsync());

        await AssertKeptAsync(approved);
        await AssertRevokedAsync(pending);
    }

    /// <summary>A server from before the hash leaves it in place when it revokes a device, for example after a rollback.</summary>
    [TestMethod]
    public async Task A_Revoked_Row_Gives_Up_Its_Hash()
    {
        var revoked = AddDevice(DeviceStatus.Revoked, day: 1, hash: DeviceKey.Hash(_key));

        Assert.AreEqual(0, await UpgradeAsync());

        Assert.IsNull((await _db.Devices.SingleAsync(d => d.Id == revoked, Ct)).ActiveKeyHash);
    }

    [TestMethod]
    public async Task The_Upgrade_Ends_Sessions_Of_Pending_Devices()
    {
        var approved = AddDevice(DeviceStatus.Approved, day: 1);
        AddToken(AddDevice(DeviceStatus.Pending, day: 2, key: TestDeviceKeys.New()));
        var kept = AddToken(approved);

        await UpgradeAsync();

        Assert.AreEqual(kept, (await _db.RefreshTokens.SingleAsync(Ct)).Id);
    }

    [TestMethod]
    public async Task The_Same_Key_In_Two_Accounts_Is_No_Duplicate()
    {
        var first = AddDevice(DeviceStatus.Approved, day: 1);
        _userId = await AddUserAsync("other@example.com");
        var second = AddDevice(DeviceStatus.Approved, day: 2);

        Assert.AreEqual(0, await UpgradeAsync());

        await AssertKeptAsync(first);
        await AssertKeptAsync(second);
    }

    [TestMethod]
    [DataRow(null)]
    [DataRow("not-a-key")]
    public async Task Rows_Without_A_Usable_Key_Are_Left_Alone(string? key)
    {
        AddDevice(DeviceStatus.Approved, day: 1, key: key);
        AddDevice(DeviceStatus.Approved, day: 2, key: key);

        Assert.AreEqual(0, await UpgradeAsync());

        foreach (var device in await _db.Devices.ToListAsync(Ct))
        {
            Assert.AreEqual(DeviceStatus.Approved, device.Status);
            Assert.IsNull(device.ActiveKeyHash);
        }
    }

    [TestMethod]
    public async Task Running_It_Twice_Changes_Nothing()
    {
        var kept = AddDevice(DeviceStatus.Approved, day: 1);
        AddDevice(DeviceStatus.Pending, day: 2);
        Assert.AreEqual(1, await UpgradeAsync());

        Assert.AreEqual(0, await UpgradeAsync());

        await AssertKeptAsync(kept);
        Assert.AreEqual(1, await _db.AuditEvents.CountAsync(Ct));
    }

    // --- Helpers ---

    private async Task<int> UpgradeAsync()
    {
        await _db.SaveChangesAsync(Ct);
        _db.ChangeTracker.Clear();
        var revoked = await DatabaseUpgrade.RunAsync(_db);
        _db.ChangeTracker.Clear();
        return revoked;
    }

    private async Task AssertKeptAsync(Guid id)
    {
        var device = await _db.Devices.SingleAsync(d => d.Id == id, Ct);
        Assert.AreEqual(DeviceStatus.Approved, device.Status);
        Assert.AreEqual(DeviceKey.Hash(_key), device.ActiveKeyHash);
    }

    private async Task AssertRevokedAsync(Guid id)
    {
        var device = await _db.Devices.SingleAsync(d => d.Id == id, Ct);
        Assert.AreEqual(DeviceStatus.Revoked, device.Status);
        Assert.IsNotNull(device.RevokedAt);
        Assert.IsNull(device.ActiveKeyHash);
    }

    private async Task<Guid> AddUserAsync(string email)
    {
        var user = new User
        {
            Id = Guid.NewGuid(), Email = email, PasswordVerifier = [1], PasswordKdfConfig = "{}", CreatedAt = Start, UpdatedAt = Start,
        };
        _db.Users.Add(user);
        await _db.SaveChangesAsync(Ct);
        return user.Id;
    }

    private Guid AddDevice(DeviceStatus status, int day, int? seenDay = null, string? hash = null) =>
        AddDevice(status, day, _key, seenDay, hash);

    private Guid AddDevice(DeviceStatus status, int day, string? key, int? seenDay = null, string? hash = null)
    {
        var device = new Device
        {
            Id = Guid.NewGuid(), UserId = _userId, DeviceName = "Phone", Platform = "test", ClientType = "mobile", Status = status,
            DevicePublicKey = key, ActiveKeyHash = hash, CreatedAt = Start.AddDays(day),
            ApprovedAt = status == DeviceStatus.Approved ? Start.AddDays(day) : null,
            LastSeenAt = seenDay is { } seen ? Start.AddDays(seen) : null,
        };
        _db.Devices.Add(device);
        return device.Id;
    }

    private Guid AddToken(Guid deviceId)
    {
        var token = new RefreshToken
        {
            Id = Guid.NewGuid(), UserId = _userId, DeviceId = deviceId, TokenHash = Guid.NewGuid().ToString("N"),
            CreatedAt = Start, ExpiresAt = Start.AddYears(10),
        };
        _db.RefreshTokens.Add(token);
        return token.Id;
    }

    private Guid AddEnvelope(Guid deviceId, int day)
    {
        var envelope = new VaultKeyEnvelope
        {
            Id = Guid.NewGuid(), UserId = _userId, DeviceId = deviceId, EnvelopeType = EnvelopeType.Device,
            WrappedKeyPayload = [1], CreatedAt = Start.AddDays(day),
        };
        _db.VaultKeyEnvelopes.Add(envelope);
        return envelope.Id;
    }

    private CancellationToken Ct => TestContext.CancellationToken;

    public TestContext TestContext { get; set; } = null!;
}
