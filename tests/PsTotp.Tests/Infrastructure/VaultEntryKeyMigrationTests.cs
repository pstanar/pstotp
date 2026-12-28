using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Tests.Infrastructure;

/// <summary>The upgrade that gives vault entries a key per account has to keep the entries that are already there.</summary>
[TestClass]
public class VaultEntryKeyMigrationTests
{
    [TestMethod]
    public async Task Existing_Entries_Survive_And_The_Id_Is_Then_Unique_Per_Account()
    {
        using var database = new TestDatabase();
        await using var db = new AppDbContext(database.Options);
        await db.GetService<IMigrator>().MigrateAsync("LoginSessionDevice");
        var (first, second) = (NewUser(), NewUser());
        var (live, deleted) = (NewEntry(first), NewEntry(first));
        deleted.DeletedAt = deleted.UpdatedAt;
        db.AddRange(first, second, live, deleted);
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();

        await db.Database.MigrateAsync();

        var kept = await db.VaultEntries.AsNoTracking().ToDictionaryAsync(e => e.Id);
        Assert.HasCount(2, kept);
        CollectionAssert.AreEqual(live.EntryPayload, kept[live.Id].EntryPayload);
        Assert.AreEqual(live.EntryVersion, kept[live.Id].EntryVersion);
        Assert.AreEqual(first.Id, kept[live.Id].UserId);
        Assert.IsNull(kept[live.Id].DeletedAt);
        Assert.IsNotNull(kept[deleted.Id].DeletedAt);

        var sameId = NewEntry(second);
        sameId.Id = live.Id;
        db.Add(sameId);
        await db.SaveChangesAsync();
        Assert.AreEqual(2, await db.VaultEntries.CountAsync(e => e.Id == live.Id));
    }

    private static User NewUser() => new()
    {
        Id = Guid.NewGuid(), Email = $"{Guid.NewGuid():N}@example.com", PasswordVerifier = [1], PasswordKdfConfig = "{}",
        CreatedAt = DateTime.UtcNow, UpdatedAt = DateTime.UtcNow,
    };

    private static VaultEntry NewEntry(User user) => new()
    {
        Id = Guid.NewGuid(), UserId = user.Id, EntryPayload = [1, 2, 3], EntryVersion = 7,
        CreatedAt = DateTime.UtcNow, UpdatedAt = DateTime.UtcNow,
    };
}
