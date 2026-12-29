using System.Globalization;
using System.Text;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Domain;

namespace PsTotp.Server.Infrastructure.Data;

/// <summary>Thrown when an upgrade can't go on because several accounts have the same email. The message is for the operator.</summary>
public sealed class DuplicateEmailException(string message) : Exception(message);

/// <summary>Brings a database up to the version of this binary.</summary>
public static class DatabaseUpgrade
{
    /// <summary>
    /// Normalises the stored emails, then applies the pending migrations. The emails are done here and not in a
    /// migration because the databases disagree on lower case: SQLite's <c>lower()</c> only knows ASCII, for one.
    /// Afterwards it fills in the key hashes of the devices, see <see cref="DeviceKeyUpgrade"/>.
    /// </summary>
    /// <returns>The number of duplicate devices that were revoked.</returns>
    /// <exception cref="DuplicateEmailException">Nothing was changed.</exception>
    public static async Task<int> RunAsync(AppDbContext db)
    {
        // Without an applied migration the database is new, or not even there yet.
        if ((await db.Database.GetAppliedMigrationsAsync()).Any())
            await NormalizeEmailsAsync(db);

        await db.Database.MigrateAsync();
        return await DeviceKeyUpgrade.RunAsync(db);
    }

    private static async Task NormalizeEmailsAsync(AppDbContext db)
    {
        var accounts = await db.Users.Select(u => new { u.Id, u.Email }).ToListAsync();

        var duplicates = accounts.GroupBy(a => EmailAddress.Normalize(a.Email)).Where(g => g.Count() > 1).ToList();
        if (duplicates.Count > 0)
            throw new DuplicateEmailException(await DescribeAsync(db, duplicates.SelectMany(g => g.Select(a => a.Id)).ToList()));

        await using var transaction = await db.Database.BeginTransactionAsync();
        foreach (var account in accounts)
        {
            var email = EmailAddress.Normalize(account.Email);
            if (email != account.Email)
                await db.Users.Where(u => u.Id == account.Id).ExecuteUpdateAsync(s => s.SetProperty(u => u.Email, email));
        }
        await transaction.CommitAsync();
    }

    private static async Task<string> DescribeAsync(AppDbContext db, List<Guid> ids)
    {
        // Filtered in memory: MySQL's provider can't translate a query with a list of IDs.
        var accounts = (await db.Users
                .Select(u => new { u.Id, u.Email, u.CreatedAt, u.LastLoginAt, Entries = u.VaultEntries.Count(e => e.DeletedAt == null) })
                .ToListAsync())
            .Where(u => ids.Contains(u.Id));

        var text = new StringBuilder(
            "The database was not upgraded: these accounts have the same email address except for upper and lower case or spaces, " +
            "which is no longer allowed.").AppendLine();
        foreach (var a in accounts.OrderBy(a => EmailAddress.Normalize(a.Email), StringComparer.Ordinal).ThenBy(a => a.CreatedAt))
        {
            text.AppendLine(CultureInfo.InvariantCulture,
                $"  {a.Id}  \"{a.Email}\"  created {a.CreatedAt:yyyy-MM-dd HH:mm}  last sign-in {a.LastLoginAt?.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) ?? "never"}  vault entries {a.Entries}");
        }
        text.Append("Find out which one belongs to the owner of the address, give each other one a new address with " +
                    "--rename-account ID NEW_EMAIL, and start again. See docs/TROUBLESHOOTING.md.");
        return text.ToString();
    }
}
