using Microsoft.Extensions.Configuration;
using PsTotp.Server.Domain;

namespace PsTotp.Server.Infrastructure.Services;

/// <summary>The <c>Admins</c> setting: the emails of the accounts that are administrators.</summary>
public static class AdminList
{
    /// <summary>
    /// Whether the account with this stored email is listed. The comparison is exact on purpose: stored emails are
    /// normalised, and ignoring case would also match letters that merely share an upper-case form.
    /// </summary>
    public static bool Contains(IConfiguration configuration, string storedEmail) =>
        (configuration.GetSection("Admins").Get<string[]>() ?? [])
            .Any(admin => string.Equals(EmailAddress.Normalize(admin), storedEmail, StringComparison.Ordinal));
}
