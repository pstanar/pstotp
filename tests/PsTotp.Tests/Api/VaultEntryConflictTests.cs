using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using PsTotp.Server.Infrastructure.Data;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>
/// Two writers on one vault entry, entries that were deleted, and IDs that another account uses too.
/// </summary>
[TestClass]
public class VaultEntryConflictTests : IntegrationTestBase
{
    private const string MyPayload = "AQEB";
    private const string OtherPayload = "AgIC";

    private readonly OtherWriter _otherWriter = new();

    protected override DbContextOptions<AppDbContext> ConfigureDatabase(DbContextOptions<AppDbContext> options)
    {
        _otherWriter.Options = options;
        return new DbContextOptionsBuilder<AppDbContext>(options).AddInterceptors(_otherWriter).Options;
    }

    [TestMethod]
    public async Task An_Edit_That_Loses_A_Race_Against_Another_Edit_Is_A_Conflict()
    {
        var (_, client) = await RegisterTestUserAsync();
        var id = await CreateEntryAsync(client);

        _otherWriter.BeforeNextSave(db => EditAsync(db, id));
        var response = await PutAsync(client, id, version: 1);

        Assert.AreEqual(HttpStatusCode.Conflict, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.AreEqual(2, body.GetProperty("currentVersion").GetInt32());
        var entry = await SingleEntryAsync(client);
        Assert.AreEqual(OtherPayload, entry.GetProperty("entryPayload").GetString());
        Assert.AreEqual(2, entry.GetProperty("entryVersion").GetInt32());
    }

    [TestMethod]
    public async Task An_Edit_That_Loses_A_Race_Against_A_Delete_Is_A_Conflict()
    {
        var (_, client) = await RegisterTestUserAsync();
        var id = await CreateEntryAsync(client);

        _otherWriter.BeforeNextSave(db => db.VaultEntries.Where(e => e.Id == id).ExecuteUpdateAsync(s => s
            .SetProperty(e => e.DeletedAt, DateTime.UtcNow)
            .SetProperty(e => e.EntryVersion, e => e.EntryVersion + 1)));
        var response = await PutAsync(client, id, version: 1);

        Assert.AreEqual(HttpStatusCode.Conflict, response.StatusCode);
        Assert.IsTrue(IsDeleted(await SingleEntryAsync(client)));
    }

    [TestMethod]
    public async Task Creating_An_Entry_That_Another_Request_Just_Created_Is_A_Conflict()
    {
        var (user, client) = await RegisterTestUserAsync();
        var id = Guid.NewGuid();

        _otherWriter.BeforeNextSave(async db =>
        {
            db.VaultEntries.Add(new()
            {
                Id = id, UserId = Guid.Parse(user.UserId), EntryPayload = Convert.FromBase64String(OtherPayload), EntryVersion = 1,
                CreatedAt = DateTime.UtcNow, UpdatedAt = DateTime.UtcNow,
            });
            await db.SaveChangesAsync();
        });
        var response = await PutAsync(client, id, version: 0);

        Assert.AreEqual(HttpStatusCode.Conflict, response.StatusCode);
        Assert.AreEqual(OtherPayload, (await SingleEntryAsync(client)).GetProperty("entryPayload").GetString());
    }

    [TestMethod]
    public async Task A_Delete_Wins_A_Race_Against_An_Edit()
    {
        var (_, client) = await RegisterTestUserAsync();
        var id = await CreateEntryAsync(client);

        _otherWriter.BeforeNextSave(db => EditAsync(db, id));
        var response = await client.DeleteAsync($"/api/vault/{id}");

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        var entry = await SingleEntryAsync(client);
        Assert.IsTrue(IsDeleted(entry));
        Assert.AreEqual(3, entry.GetProperty("entryVersion").GetInt32());
    }

    [TestMethod]
    public async Task A_Reorder_Survives_An_Edit_Made_At_The_Same_Time()
    {
        var (_, client) = await RegisterTestUserAsync();
        var first = await CreateEntryAsync(client);
        var second = await CreateEntryAsync(client);

        _otherWriter.BeforeNextSave(db => EditAsync(db, first));
        var response = await client.PostAsJsonAsync("/api/vault/reorder", new { entryIds = new[] { second, first } });

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        var entries = await EntriesAsync(client);
        CollectionAssert.AreEqual(new[] { second, first }, entries.Select(e => e.GetProperty("id").GetGuid()).ToList());
        Assert.AreEqual(OtherPayload, entries[1].GetProperty("entryPayload").GetString());
    }

    [TestMethod]
    public async Task A_Reorder_That_Keeps_Losing_Is_A_Conflict()
    {
        var (_, client) = await RegisterTestUserAsync();
        var first = await CreateEntryAsync(client);
        var second = await CreateEntryAsync(client);

        _otherWriter.BeforeEverySave(db => EditAsync(db, first));
        var response = await client.PostAsJsonAsync("/api/vault/reorder", new { entryIds = new[] { second, first } });

        Assert.AreEqual(HttpStatusCode.Conflict, response.StatusCode);
    }

    [TestMethod]
    public async Task A_Deleted_Entry_Can_Not_Be_Edited()
    {
        var (_, client) = await RegisterTestUserAsync();
        var id = await CreateEntryAsync(client);
        await client.DeleteAsync($"/api/vault/{id}");
        var deleted = await SingleEntryAsync(client);

        var response = await PutAsync(client, id, deleted.GetProperty("entryVersion").GetInt32());

        // Not 410: clients take a 409 as "use what the server has", which here is the deletion.
        Assert.AreEqual(HttpStatusCode.Conflict, response.StatusCode);
        Assert.AreEqual(deleted.GetRawText(), (await SingleEntryAsync(client)).GetRawText());
    }

    [TestMethod]
    public async Task Deleting_An_Entry_Again_Changes_Nothing()
    {
        var (_, client) = await RegisterTestUserAsync();
        var id = await CreateEntryAsync(client);
        await client.DeleteAsync($"/api/vault/{id}");
        var deleted = await SingleEntryAsync(client);

        var response = await client.DeleteAsync($"/api/vault/{id}");

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        Assert.AreEqual(deleted.GetRawText(), (await SingleEntryAsync(client)).GetRawText());
    }

    [TestMethod]
    public async Task Two_Accounts_Can_Use_The_Same_Entry_Id()
    {
        // What happens when a device moves its entries to another account on the same server.
        var (_, first) = await RegisterTestUserAsync();
        var (_, second) = await RegisterTestUserAsync();
        var id = await CreateEntryAsync(first);

        var response = await PutAsync(second, id, version: 4, OtherPayload);

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        (await PutAsync(second, id, version: 1, OtherPayload)).EnsureSuccessStatusCode();
        await second.DeleteAsync($"/api/vault/{id}");
        var untouched = await SingleEntryAsync(first);
        Assert.AreEqual(MyPayload, untouched.GetProperty("entryPayload").GetString());
        Assert.AreEqual(1, untouched.GetProperty("entryVersion").GetInt32());
        Assert.IsFalse(IsDeleted(untouched));
        Assert.IsTrue(IsDeleted(await SingleEntryAsync(second)));
    }

    private static async Task<Guid> CreateEntryAsync(HttpClient client)
    {
        var id = Guid.NewGuid();
        (await PutAsync(client, id, version: 0)).EnsureSuccessStatusCode();
        return id;
    }

    private static Task<HttpResponseMessage> PutAsync(HttpClient client, Guid id, int version, string payload = MyPayload) =>
        client.PutAsJsonAsync($"/api/vault/{id}", new { entryPayload = payload, entryVersion = version });

    private static async Task<List<JsonElement>> EntriesAsync(HttpClient client) =>
        [.. (await client.GetFromJsonAsync<JsonElement>("/api/vault")).GetProperty("entries").EnumerateArray()];

    private static async Task<JsonElement> SingleEntryAsync(HttpClient client) => (await EntriesAsync(client)).Single();

    private static bool IsDeleted(JsonElement entry) => entry.TryGetProperty("deletedAt", out var at) && at.ValueKind != JsonValueKind.Null;

    private static Task<int> EditAsync(AppDbContext db, Guid id)
    {
        var payload = Convert.FromBase64String(OtherPayload);
        return db.VaultEntries.Where(e => e.Id == id).ExecuteUpdateAsync(s => s
            .SetProperty(e => e.EntryPayload, payload)
            .SetProperty(e => e.EntryVersion, e => e.EntryVersion + 1));
    }

    /// <summary>Writes to the database after a request has read an entry and before it saves its own change.</summary>
    private sealed class OtherWriter : SaveChangesInterceptor
    {
        private Func<AppDbContext, Task>? _write;
        private bool _repeat;

        public DbContextOptions<AppDbContext> Options { get; set; } = null!;

        public void BeforeNextSave(Func<AppDbContext, Task> write) => (_write, _repeat) = (write, false);

        public void BeforeEverySave(Func<AppDbContext, Task> write) => (_write, _repeat) = (write, true);

        public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            if (_write is { } write)
            {
                if (!_repeat) _write = null;
                await using var db = new AppDbContext(Options);
                await write(db);
            }
            return result;
        }
    }
}
