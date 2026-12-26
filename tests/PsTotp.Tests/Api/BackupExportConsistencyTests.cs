using System.Data.Common;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>The export reads one table after another, while users keep working.</summary>
[TestClass]
public class BackupExportConsistencyTests : IntegrationTestBase
{
    private readonly AccountAddedDuringExport _interceptor = new();

    protected override Dictionary<string, string?> GetAdditionalConfig() => new() { ["Admins:0"] = "admin@example.com" };

    private protected override TestDatabase CreateDatabase() => new(sqliteFile: true);

    protected override DbContextOptions<AppDbContext> ConfigureDatabase(DbContextOptions<AppDbContext> options)
    {
        _interceptor.Options = options;
        return new DbContextOptionsBuilder<AppDbContext>(options).AddInterceptors(_interceptor).Options;
    }

    [TestMethod]
    public async Task An_Account_Added_During_An_Export_Leaves_No_Entry_Without_Its_Account()
    {
        var (adminClient, _) = await RegisterAdminAsync();
        _interceptor.Armed = true;

        var backup = await ExportBackupAsync(adminClient);

        Assert.IsNotNull(_interceptor.Write, "test precondition: the account was added during the export");
        await _interceptor.Write;
        var data = JsonNode.Parse(OpenBackup(backup).Data)!;
        var users = data["users"]!.AsArray().Select(u => (string)u!["id"]!).ToHashSet();
        foreach (var entry in data["vaultEntries"]!.AsArray())
            Assert.Contains((string)entry!["userId"]!, users);
        adminClient.Dispose();
    }

    /// <summary>
    /// Adds a user with an entry, on a connection of its own, just before the export reads the entries: after it has
    /// read the users.
    /// </summary>
    private sealed class AccountAddedDuringExport : DbCommandInterceptor
    {
        public DbContextOptions<AppDbContext> Options = null!;
        public bool Armed;
        public Task? Write;

        public override async ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(DbCommand command,
            CommandEventData eventData, InterceptionResult<DbDataReader> result, CancellationToken cancellationToken = default)
        {
            if (Armed && command.CommandText.Contains("VaultEntries"))
            {
                Armed = false;
                Write = Task.Run(AddAccountAsync, cancellationToken);
                // Where the export holds the write off, it finishes only after the export, so don't wait for long.
                await Task.WhenAny(Write, Task.Delay(TimeSpan.FromSeconds(2), cancellationToken));
            }
            return result;
        }

        private async Task AddAccountAsync()
        {
            await using var db = new AppDbContext(Options);
            var now = DateTime.UtcNow;
            var user = new User
            {
                Id = Guid.NewGuid(), Email = "late@example.com", PasswordVerifier = [1], PasswordKdfConfig = "{}",
                CreatedAt = now, UpdatedAt = now,
            };
            db.Users.Add(user);
            db.VaultEntries.Add(new VaultEntry
            {
                Id = Guid.NewGuid(), UserId = user.Id, EntryPayload = [1], EntryVersion = 1, CreatedAt = now, UpdatedAt = now,
            });
            await db.SaveChangesAsync();
        }
    }
}
