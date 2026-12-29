using System.Net;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Api.EndPoints;
using PsTotp.Server.Domain.Entities;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>A backup too large to be written as one JSON string.</summary>
[TestClass]
public class BackupLargeTests : IntegrationTestBase
{
    protected override Dictionary<string, string?> GetAdditionalConfig() => new()
    {
        ["Admins:0"] = "admin@example.com",
    };

    [TestMethod]
    public async Task A_Backup_Over_125_MB_Can_Be_Exported_And_Restored()
    {
        const int eventCount = 130;
        const int eventSize = 1_000_000;
        var (adminClient, adminId) = await RegisterAdminAsync();
        using var _ = adminClient;
        // Quoted: PostgreSQL and MySQL store event data as JSON.
        var eventData = $"\"{Convert.ToBase64String(RandomNumberGenerator.GetBytes(eventSize / 4 * 3))}\"";
        // A few at a time: MySQL refuses a statement over 64 MB.
        for (var added = 0; added < eventCount; added += 10)
        {
            var (scope, db) = GetDbContext();
            using (scope)
            {
                db.AuditEvents.AddRange(Enumerable.Range(0, 10).Select(i => new AuditEvent
                {
                    Id = Guid.NewGuid(), UserId = Guid.Parse(adminId), EventType = "large_test_event",
                    EventData = eventData, CreatedAt = DateTime.UtcNow,
                }));
                await db.SaveChangesAsync(TestContext.CancellationToken);
            }
        }

        var backup = await ExportBackupAsync(adminClient);
        var response = await RestoreAsync(adminClient, backup);

        Assert.IsGreaterThan(eventCount * eventSize, backup.Length);
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        var (restoredScope, restored) = GetDbContext();
        using (restoredScope)
            Assert.AreEqual(eventCount, await restored.AuditEvents.CountAsync(
                e => e.EventType == "large_test_event", TestContext.CancellationToken));
    }

    [TestMethod]
    public void The_Size_Check_Matches_The_Restore_Limit()
    {
        // The payload is base64 in the file: four characters for every three bytes.
        const long limit = BackupEndpoints.MaxRestoreBytes;

        Assert.IsTrue(BackupEndpoints.FitsRestore(limit / 4 * 3 - 1_000));
        Assert.IsFalse(BackupEndpoints.FitsRestore(limit / 4 * 3));
    }

    public TestContext TestContext { get; set; } = null!;
}
