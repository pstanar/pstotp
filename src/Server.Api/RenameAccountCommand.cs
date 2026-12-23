using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Domain;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Server.Api;

/// <summary>
/// <c>--rename-account ID NEW_EMAIL</c>: gives an account another email and exits. It is how the operator resolves
/// the duplicates that stop an upgrade (<see cref="DatabaseUpgrade"/>), so it must work before that upgrade.
/// </summary>
public static class RenameAccountCommand
{
    public const string Flag = "--rename-account";

    /// <summary>
    /// True when the arguments ask for this command. Missing values are null, and <paramref name="hostArgs"/> is
    /// what's left for the generic host.
    /// </summary>
    public static bool TryParse(string[] args, out string? accountId, out string? newEmail, out string[] hostArgs)
    {
        accountId = null;
        newEmail = null;
        hostArgs = args;

        var index = Array.IndexOf(args, Flag);
        if (index < 0)
            return false;

        var values = args.Skip(index + 1).TakeWhile(a => !a.StartsWith('-')).Take(2).ToArray();
        accountId = values.ElementAtOrDefault(0);
        newEmail = values.ElementAtOrDefault(1);
        hostArgs = [.. args[..index], .. args[(index + 1 + values.Length)..]];
        return true;
    }

    /// <returns>The process exit code: 0 when the account was renamed.</returns>
    public static async Task<int> RunAsync(AppDbContext db, string? accountId, string? newEmail, TextWriter output)
    {
        if (!Guid.TryParse(accountId, out var id) || newEmail is null || !newEmail.Contains('@', StringComparison.Ordinal))
        {
            await output.WriteLineAsync($"Usage: {Flag} ID NEW_EMAIL");
            return 1;
        }

        var email = EmailAddress.Normalize(newEmail);
        var accounts = await db.Users.Select(u => new { u.Id, u.Email }).ToListAsync();
        if (accounts.FirstOrDefault(a => a.Id == id) is not { } account)
        {
            await output.WriteLineAsync($"No account has the ID {id}.");
            return 1;
        }
        if (accounts.Any(a => a.Id != id && EmailAddress.Normalize(a.Email) == email))
        {
            await output.WriteLineAsync($"Another account already uses {email}.");
            return 1;
        }

        // Its sessions and role came with the old email. The role is worked out again at the next sign-in.
        await using var transaction = await db.Database.BeginTransactionAsync();
        await db.RefreshTokens.Where(t => t.UserId == id && t.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.RevokedAt, DateTime.UtcNow));
        await db.Users.Where(u => u.Id == id)
            .ExecuteUpdateAsync(s => s.SetProperty(u => u.Email, email).SetProperty(u => u.Role, UserRole.User));
        await transaction.CommitAsync();

        await output.WriteLineAsync($"Account {id} is now {email} (was \"{account.Email}\"). It has to sign in again.");
        return 0;
    }
}
