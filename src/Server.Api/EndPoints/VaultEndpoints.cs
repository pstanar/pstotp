using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Application.DTOs;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Server.Api.EndPoints;

public static class VaultEndpoints
{
    private const int MaxSaveAttempts = 5;

    public static async Task<IResult> GetVault(
        ClaimsPrincipal user,
        AppDbContext db)
    {
        var userId = DeviceAuthHelper.GetUserId(user);

        var entries = await db.VaultEntries
            .Where(e => e.UserId == userId)
            .OrderBy(e => e.SortOrder)
            .Select(e => new VaultEntryDto(
                e.Id,
                Convert.ToBase64String(e.EntryPayload),
                e.EntryVersion,
                e.DeletedAt,
                e.UpdatedAt,
                e.SortOrder))
            .ToListAsync();

        return Results.Ok(new VaultSyncResponse(entries, DateTime.UtcNow));
    }

    public static async Task<IResult> UpsertEntry(
        Guid entryId,
        VaultEntryUpsertRequest request,
        ClaimsPrincipal user,
        AppDbContext db)
    {
        var userId = DeviceAuthHelper.GetUserId(user);

        if (Base64Guard.Check(request.EntryPayload, "Entry payload") is { } badPayload)
            return badPayload;

        var now = DateTime.UtcNow;

        var existing = await db.VaultEntries
            .FirstOrDefaultAsync(e => e.Id == entryId && e.UserId == userId);

        if (existing != null)
        {
            // A deletion is final, whatever version the client has. Clients take a 409 as "use what the server has".
            if (existing.DeletedAt != null || existing.EntryVersion != request.EntryVersion)
                return VersionConflict(existing.EntryVersion);

            existing.EntryPayload = Convert.FromBase64String(request.EntryPayload);
            existing.EntryVersion++;
            existing.UpdatedAt = now;

            try
            {
                await db.SaveChangesAsync();
            }
            catch (DbUpdateConcurrencyException)
            {
                return VersionConflict(await GetVersionAsync(db, userId, entryId) ?? 0);
            }
            return Results.Ok(new VaultEntryUpsertResponse(existing.Id, existing.EntryVersion, existing.UpdatedAt));
        }

        // New entry: place at end
        var maxSort = await db.VaultEntries
            .Where(e => e.UserId == userId && e.DeletedAt == null)
            .MaxAsync(e => (int?)e.SortOrder) ?? -1;

        var entry = new VaultEntry
        {
            Id = entryId,
            UserId = userId,
            EntryPayload = Convert.FromBase64String(request.EntryPayload),
            EntryVersion = 1,
            SortOrder = maxSort + 1,
            CreatedAt = now,
            UpdatedAt = now,
        };

        db.VaultEntries.Add(entry);
        try
        {
            await db.SaveChangesAsync();
        }
        catch (DbUpdateException)
        {
            // Another request may have created the same entry in the meantime. Any other failure is a real one.
            if (await GetVersionAsync(db, userId, entryId) is not { } version)
                throw;
            return VersionConflict(version);
        }

        return Results.Ok(new VaultEntryUpsertResponse(entry.Id, entry.EntryVersion, entry.UpdatedAt));
    }

    public static async Task<IResult> ReorderEntries(
        VaultReorderRequest request,
        ClaimsPrincipal user,
        AppDbContext db)
    {
        var userId = DeviceAuthHelper.GetUserId(user);

        var saved = await TrySaveAsync(db, async () =>
        {
            var lookup = await db.VaultEntries
                .Where(e => e.UserId == userId && e.DeletedAt == null)
                .ToDictionaryAsync(e => e.Id);

            for (var i = 0; i < request.EntryIds.Count; i++)
            {
                if (lookup.TryGetValue(request.EntryIds[i], out var entry))
                    entry.SortOrder = i;
            }
        });

        return saved ? Results.Ok() : Busy();
    }

    public static async Task<IResult> DeleteEntry(
        Guid entryId,
        ClaimsPrincipal user,
        AppDbContext db)
    {
        var userId = DeviceAuthHelper.GetUserId(user);

        var found = false;
        var saved = await TrySaveAsync(db, async () =>
        {
            var entry = await db.VaultEntries
                .FirstOrDefaultAsync(e => e.Id == entryId && e.UserId == userId);

            found = entry is not null;
            if (entry is null || entry.DeletedAt != null)
                return;

            var now = DateTime.UtcNow;
            entry.DeletedAt = now;
            entry.UpdatedAt = now;
            entry.EntryVersion++;
        });

        if (!saved) return Busy();
        return found ? Results.Ok() : Results.NotFound();
    }

    /// <summary>
    /// Saves a change that applies whatever version the entries have. When another request changes one of them in the
    /// meantime, <paramref name="change"/> runs again on fresh data. False when that keeps happening.
    /// </summary>
    private static async Task<bool> TrySaveAsync(AppDbContext db, Func<Task> change)
    {
        for (var attempt = 0; attempt < MaxSaveAttempts; attempt++)
        {
            await change();
            try
            {
                await db.SaveChangesAsync();
                return true;
            }
            catch (DbUpdateConcurrencyException)
            {
                db.ChangeTracker.Clear();
            }
        }
        return false;
    }

    private static Task<int?> GetVersionAsync(AppDbContext db, Guid userId, Guid entryId) =>
        db.VaultEntries.AsNoTracking()
            .Where(e => e.UserId == userId && e.Id == entryId)
            .Select(e => (int?)e.EntryVersion)
            .FirstOrDefaultAsync();

    private static IResult VersionConflict(int currentVersion) =>
        Results.Conflict(new { Error = "Version conflict", CurrentVersion = currentVersion });

    private static IResult Busy() =>
        Results.Conflict(new { Error = "The vault is being changed by another request; try again" });
}
