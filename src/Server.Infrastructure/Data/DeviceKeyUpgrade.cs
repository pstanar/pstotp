using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Services;

namespace PsTotp.Server.Infrastructure.Data;

/// <summary>
/// Fills <see cref="Device.ActiveKeyHash"/> for devices from before it existed, in an upgraded database or a restored
/// backup. Where an account has several active devices with the same key, one stays and the others are revoked. It also
/// ends the sessions of pending devices.
/// </summary>
public static class DeviceKeyUpgrade
{
    /// <summary>Runs in the current transaction if there is one, otherwise in its own.</summary>
    /// <returns>The number of duplicates that were revoked.</returns>
    public static async Task<int> RunAsync(AppDbContext db)
    {
        // A server from before the hash leaves it in place when it revokes a device, and that would block the key.
        await db.Devices.Where(d => d.Status == DeviceStatus.Revoked && d.ActiveKeyHash != null)
            .ExecuteUpdateAsync(s => s.SetProperty(d => d.ActiveKeyHash, (string?)null));

        // A pending device's session may be from before sign-ins had to prove the device key. Approving the device must not
        // approve such a session with it. A pending device has nothing to lose: it signs in again to be approved. Its access
        // token is refused by its version, see SharedConstants.TokenVersion.
        var pending = db.Devices.Where(d => d.Status == DeviceStatus.Pending).Select(d => d.Id);
        await db.RefreshTokens.Where(t => pending.Contains(t.DeviceId)).ExecuteDeleteAsync();

        var active = db.Devices.Where(d => d.Status != DeviceStatus.Revoked && d.DevicePublicKey != null);
        var unhashed = await active.Where(d => d.ActiveKeyHash == null)
            .Select(d => new { d.UserId, d.DevicePublicKey }).ToListAsync();
        var users = unhashed.Where(d => DeviceKey.Hash(d.DevicePublicKey) is not null).Select(d => d.UserId).ToHashSet();
        if (users.Count == 0)
            return 0;

        await using var transaction = db.Database.CurrentTransaction is null ? await db.Database.BeginTransactionAsync() : null;

        var groups = (await active.ToListAsync())
            .Where(d => users.Contains(d.UserId))
            .Select(d => (Device: d, Hash: DeviceKey.Hash(d.DevicePublicKey)))
            .Where(d => d.Hash is not null)
            .GroupBy(d => (d.Device.UserId, d.Hash), d => d.Device)
            .Select(g => (g.Key.Hash, Devices: g
                .OrderByDescending(d => d.Status == DeviceStatus.Approved)
                .ThenByDescending(d => d.LastSeenAt ?? d.ApprovedAt ?? d.CreatedAt)
                .ThenByDescending(d => d.CreatedAt)
                .ToList()))
            .ToList();

        var revoked = 0;
        foreach (var (_, devices) in groups.Where(g => g.Devices.Count > 1))
        {
            await RevokeDuplicatesAsync(db, devices[0], devices[1..]);
            revoked += devices.Count - 1;
        }
        // Saved first, so that a duplicate has given up the hash before the kept device takes it.
        await db.SaveChangesAsync();

        foreach (var (hash, devices) in groups)
            devices[0].ActiveKeyHash = hash;
        await db.SaveChangesAsync();

        if (transaction is not null)
            await transaction.CommitAsync();
        return revoked;
    }

    private static async Task RevokeDuplicatesAsync(AppDbContext db, Device kept, List<Device> duplicates)
    {
        var ids = duplicates.Select(d => d.Id).ToHashSet();
        var now = DateTime.UtcNow;

        // The IDs are compared in memory: MySQL's provider can't translate these queries with a list of them.
        var envelopes = (await db.VaultKeyEnvelopes
                .Where(e => e.UserId == kept.UserId && e.EnvelopeType == EnvelopeType.Device && e.RevokedAt == null)
                .ToListAsync())
            .Where(e => e.DeviceId is { } id && (id == kept.Id || ids.Contains(id)))
            .OrderByDescending(e => e.CreatedAt).ToList();
        // The key is the same, so the kept device can open the envelope of a duplicate.
        if (envelopes.Count > 0 && envelopes.All(e => e.DeviceId != kept.Id))
            envelopes[0].DeviceId = kept.Id;
        foreach (var envelope in envelopes.Where(e => e.DeviceId != kept.Id))
            envelope.RevokedAt = now;

        var tokens = await db.RefreshTokens.Where(t => t.UserId == kept.UserId && t.RevokedAt == null).ToListAsync();
        foreach (var token in tokens.Where(t => ids.Contains(t.DeviceId)))
            token.RevokedAt = now;

        var recoveries = await db.RecoverySessions
            .Where(r => r.UserId == kept.UserId && (r.Status == RecoverySessionStatus.Pending || r.Status == RecoverySessionStatus.Ready))
            .ToListAsync();
        foreach (var recovery in recoveries.Where(r => r.ReplacementDeviceId is { } id && ids.Contains(id)))
            recovery.ReplacementDeviceId = kept.Id;

        var audit = new AuditService(db);
        foreach (var duplicate in duplicates)
        {
            duplicate.Revoke();
            audit.LogEvent("device_revoked", duplicate.UserId, duplicate.Id, new { reason = "duplicate", keptDeviceId = kept.Id });
        }
    }
}
