using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Domain.Entities;

namespace PsTotp.Server.Infrastructure.Data;

public static class UserQueries
{
    /// <summary>
    /// The account with exactly this normalised email. MySQL's default collation also matches letters that differ only
    /// by an accent, which is another mailbox, so the database's answer is compared again.
    /// </summary>
    public static async Task<User?> FindByEmailAsync(this IQueryable<User> users, string email)
    {
        var user = await users.FirstOrDefaultAsync(u => u.Email == email);
        return user?.Email == email ? user : null;
    }
}
