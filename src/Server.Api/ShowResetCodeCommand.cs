using System.Globalization;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Api.EndPoints;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Server.Api;

/// <summary>
/// <c>--show-reset-code EMAIL</c>: prints the active password-reset codes for an account and exits. This is how the
/// operator of a server without SMTP hands over a code. It works while the server is running.
/// </summary>
public static class ShowResetCodeCommand
{
    private const string Flag = "--show-reset-code";

    /// <summary>
    /// True when the arguments ask for this command. <paramref name="email"/> is null when it is missing, and
    /// <paramref name="hostArgs"/> is what's left for the generic host.
    /// </summary>
    public static bool TryParse(string[] args, out string? email, out string[] hostArgs)
    {
        email = null;
        hostArgs = args;

        var index = Array.FindIndex(args, a => a == Flag || a.StartsWith(Flag + "=", StringComparison.Ordinal));
        if (index < 0)
            return false;

        var used = 1;
        if (args[index] != Flag)
        {
            email = args[index][(Flag.Length + 1)..];
        }
        else if (index + 1 < args.Length && !args[index + 1].StartsWith('-'))
        {
            email = args[index + 1];
            used = 2;
        }

        if (string.IsNullOrWhiteSpace(email))
            email = null;
        hostArgs = [.. args[..index], .. args[(index + used)..]];
        return true;
    }

    /// <returns>The process exit code: 0 when at least one code was printed.</returns>
    public static async Task<int> RunAsync(AppDbContext db, string? email, TextWriter output)
    {
        if (email is null)
        {
            await output.WriteLineAsync($"Usage: {Flag} EMAIL");
            return 1;
        }

        var now = DateTime.UtcNow;
        var usable = await db.PasswordResetSessions.AsNoTracking()
            .Where(s => !s.IsCompleted && !s.IsVerified && s.ExpiresAt > now
                        && s.FailedVerifyAttempts < PasswordResetEndpoints.MaxFailedVerifyAttempts)
            .OrderByDescending(s => s.CreatedAt)
            .ToListAsync();
        // Compared here because case sensitivity in a query depends on the database.
        var sessions = usable.Where(s => string.Equals(s.Email, email, StringComparison.OrdinalIgnoreCase)).ToList();

        if (sessions.Count == 0)
        {
            await output.WriteLineAsync(
                $"No active password reset for {email}. Start one with \"Forgot password?\" on the sign-in page, then run this again.");
            return 1;
        }

        await output.WriteLineAsync("Anyone with a code can take over the account. Give it only to the account's owner, and match the reference to their page.");
        foreach (var session in sessions)
        {
            await output.WriteLineAsync(string.Create(CultureInfo.InvariantCulture,
                $"{session.VerificationCode}  reference {session.Id.ToString()[..8]}  {session.Email}  requested {session.CreatedAt:HH:mm:ss} UTC, expires {session.ExpiresAt:HH:mm:ss} UTC"));
        }
        return 0;
    }
}
