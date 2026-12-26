using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>
/// All dates in the database are UTC. Sent without a "Z", a browser reads them as local time and shifts them. Only
/// PostgreSQL marks them by itself.
/// </summary>
[TestClass]
public class UtcTimestampTests : IntegrationTestBase
{
    [TestMethod]
    public async Task Dates_Read_From_The_Database_Are_Marked_As_UTC()
    {
        var (_, client) = await RegisterTestUserAsync();
        await client.PutAsJsonAsync($"/api/vault/{Guid.NewGuid()}",
            new { entryPayload = TestDataHelper.CreateVaultEntryPayload(), entryVersion = 0 }, TestContext.CancellationToken);

        var vault = await client.GetFromJsonAsync<JsonElement>("/api/vault", TestContext.CancellationToken);
        var audit = await client.GetFromJsonAsync<JsonElement>("/api/security/audit-events", TestContext.CancellationToken);
        var devices = await client.GetFromJsonAsync<JsonElement>("/api/devices", TestContext.CancellationToken);

        StringAssert.EndsWith(vault.GetProperty("entries")[0].GetProperty("updatedAt").GetString(), "Z");
        StringAssert.EndsWith(audit.GetProperty("events")[0].GetProperty("createdAt").GetString(), "Z");
        StringAssert.EndsWith(devices.GetProperty("devices")[0].GetProperty("approvedAt").GetString(), "Z");
    }

    [TestMethod]
    public async Task A_Date_Comes_Back_As_The_Same_Moment()
    {
        var (result, _) = await RegisterTestUserAsync();
        var moment = new DateTime(2026, 3, 4, 5, 6, 7, DateTimeKind.Utc);
        var (scope, db) = GetDbContext();
        using (scope)
        {
            await db.Users.ExecuteUpdateAsync(s => s.SetProperty(u => u.DisabledAt, moment), TestContext.CancellationToken);
            var read = (await db.Users.AsNoTracking().SingleAsync(u => u.Id == Guid.Parse(result.UserId),
                TestContext.CancellationToken)).DisabledAt!.Value;

            Assert.AreEqual(moment, read);
            Assert.AreEqual(DateTimeKind.Utc, read.Kind);
        }
    }

    public TestContext TestContext { get; set; } = null!;
}
