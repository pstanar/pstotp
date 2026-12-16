using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>
/// An admin restore must not reinstate password KDF parameters the server would refuse to store today. It is
/// all-or-nothing: a rejected backup leaves the database as it was.
/// </summary>
[TestClass]
public class BackupRestoreKdfTests : IntegrationTestBase
{
    private const string BackupPassword = "BackupPassw0rd!";

    protected override Dictionary<string, string?> GetAdditionalConfig() => new()
    {
        ["Admins:0"] = "admin@example.com",
    };

    [TestMethod]
    public async Task A_Backup_With_Acceptable_Kdf_Parameters_Restores()
    {
        var (adminClient, _) = await RegisterAdminAsync();
        await RegisterTestUserAsync(NewEmail());

        var backup = await ExportBackupAsync(adminClient);
        var response = await RestoreAsync(adminClient, backup);

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        adminClient.Dispose();
    }

    [TestMethod]
    [DataRow(1, 1, 1)]
    [DataRow(64, 3, 0)]
    [DataRow(100_000, 3, 4)]
    public async Task A_Backup_With_Out_Of_Range_Kdf_Parameters_Is_Rejected_And_Changes_Nothing(
        int memoryMb, int iterations, int parallelism)
    {
        var (adminClient, _) = await RegisterAdminAsync();
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        await SetKdfConfigAsync(email, JsonSerializer.Serialize(new
        {
            Algorithm = "argon2id", MemoryMb = memoryMb, Iterations = iterations, Parallelism = parallelism,
            Salt = TestDataHelper.TestSaltBase64,
        }));

        var backup = await ExportBackupAsync(adminClient);
        var response = await RestoreAsync(adminClient, backup);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
        StringAssert.Contains(await response.Content.ReadAsStringAsync(TestContext.CancellationToken), email);
        await AssertDatabaseUntouchedAsync(email);
        adminClient.Dispose();
    }

    [TestMethod]
    [DataRow("{}")]
    [DataRow("not json")]
    public async Task A_Backup_With_An_Unreadable_Kdf_Config_Is_Rejected(string storedConfig)
    {
        var (adminClient, _) = await RegisterAdminAsync();
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        try
        {
            await SetKdfConfigAsync(email, storedConfig);
        }
        catch (DbUpdateException)
        {
            // PostgreSQL and MySQL keep this column as validated JSON, so a value that is not JSON cannot exist there.
            Assert.Inconclusive("The provider rejects invalid JSON in this column, so such a backup cannot exist.");
        }

        var response = await RestoreAsync(adminClient, await ExportBackupAsync(adminClient));

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
        await AssertDatabaseUntouchedAsync(email);
        adminClient.Dispose();
    }

    // --- Helpers ---

    private async Task<byte[]> ExportBackupAsync(HttpClient adminClient)
    {
        var response = await adminClient.PostAsJsonAsync("/api/admin/backup", new { password = BackupPassword },
            TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsByteArrayAsync(TestContext.CancellationToken);
    }

    private async Task<HttpResponseMessage> RestoreAsync(HttpClient adminClient, byte[] backup)
    {
        using var form = new MultipartFormDataContent
        {
            { new ByteArrayContent(backup), "file", "backup.json" },
            { new StringContent(BackupPassword), "password" },
        };
        return await adminClient.PostAsync("/api/admin/restore", form, TestContext.CancellationToken);
    }

    private async Task SetKdfConfigAsync(string email, string kdfConfigJson)
    {
        var (scope, db) = GetDbContext();
        using (scope)
        {
            var user = await db.Users.FirstAsync(u => u.Email == email, TestContext.CancellationToken);
            user.PasswordKdfConfig = kdfConfigJson;
            await db.SaveChangesAsync(TestContext.CancellationToken);
        }
    }

    /// <summary>A rejected restore runs before the wipe: the account is still there with its devices.</summary>
    private async Task AssertDatabaseUntouchedAsync(string email)
    {
        var (scope, db) = GetDbContext();
        using (scope)
        {
            var user = await db.Users.FirstOrDefaultAsync(u => u.Email == email, TestContext.CancellationToken);
            Assert.IsNotNull(user);
            Assert.IsTrue(await db.Devices.AnyAsync(d => d.UserId == user.Id, TestContext.CancellationToken));
        }
    }

    public TestContext TestContext { get; set; } = null!;
}
