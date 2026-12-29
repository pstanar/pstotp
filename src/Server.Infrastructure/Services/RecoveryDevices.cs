using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Server.Infrastructure.Services;

public static class RecoveryDevices
{
    /// <summary>
    /// Revokes the replacement devices of recoveries that were cancelled or ran out. A device that the owner approved
    /// from another device in the meantime is left alone; that is the one kind that has a device envelope. (Approved
    /// without an envelope means a server before 2026-12 approved it when it released the recovery material.)
    /// </summary>
    public static Task<int> RevokeUnfinishedAsync(AppDbContext db, IQueryable<Guid> deviceIds, CancellationToken ct = default) =>
        db.Devices
            .Where(d => deviceIds.Contains(d.Id)
                        && (d.Status == DeviceStatus.Pending
                            || (d.Status == DeviceStatus.Approved && !db.VaultKeyEnvelopes.Any(e =>
                                e.DeviceId == d.Id && e.EnvelopeType == EnvelopeType.Device && e.RevokedAt == null))))
            .ExecuteUpdateAsync(s => s
                .SetProperty(d => d.Status, DeviceStatus.Revoked)
                .SetProperty(d => d.RevokedAt, DateTime.UtcNow)
                .SetProperty(d => d.ActiveKeyHash, (string?)null), ct);
}
