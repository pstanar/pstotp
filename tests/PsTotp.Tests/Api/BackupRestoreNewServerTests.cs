using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using PsTotp.Server.Api;
using PsTotp.Server.Api.EndPoints;
using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Domain.Entities;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>
/// Restoring a backup on a server other than the one it came from: the admin doing it has an account there that the
/// backup doesn't hold, and which the restore removes.
/// </summary>
[TestClass]
public class BackupRestoreNewServerTests : IntegrationTestBase
{
    private const string OtherAdmin = "other-admin@example.com";

    protected override Dictionary<string, string?> GetAdditionalConfig() => new()
    {
        ["Admins:0"] = "admin@example.com",
        ["Admins:1"] = OtherAdmin,
    };

    [TestMethod]
    public async Task The_Same_Admin_With_A_New_Account_Can_Restore()
    {
        var (oldServer, oldAdminId) = await RegisterAdminAsync();
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        var backup = await ExportBackupAsync(oldServer);
        await DeleteAllUsersAsync();
        var (newServer, newAdminId) = await RegisterAdminAsync();
        Assert.AreNotEqual(oldAdminId, newAdminId);

        var response = await RestoreAsync(newServer, backup);

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        Assert.AreEqual("approved", (await LoginTestUserAsync(email, devicePublicKey: await DeviceKeyAsync(email))).Device.Status);
        var restored = await GetRestoreEventAsync();
        Assert.AreEqual(Guid.Parse(oldAdminId), restored.UserId, "the event belongs to the admin's account in the backup");
        oldServer.Dispose();
        newServer.Dispose();
    }

    [TestMethod]
    public async Task An_Admin_Who_Is_Not_In_The_Backup_Can_Restore()
    {
        var (oldServer, oldAdminId) = await RegisterAdminAsync();
        var backup = await ExportBackupAsync(oldServer);
        await DeleteAllUsersAsync();
        var (other, bearer) = await RegisterTestUserAsync(OtherAdmin);
        bearer.Dispose();
        using var newServer = CreateAuthenticatedClient(
            Guid.Parse(other.UserId), OtherAdmin, Guid.Parse(other.DeviceId), "Admin");

        var response = await RestoreAsync(newServer, backup);

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        var restored = await GetRestoreEventAsync();
        Assert.IsNull(restored.UserId);
        StringAssert.Contains(restored.EventData, OtherAdmin);
        var (scope, db) = GetDbContext();
        using (scope)
            Assert.AreEqual(Guid.Parse(oldAdminId), (await db.Users.SingleAsync(TestContext.CancellationToken)).Id);
        oldServer.Dispose();
    }

    /// <summary>
    /// Only PostgreSQL hands out dates marked as UTC, and it accepts no others. Backups from the other databases hold
    /// dates without a zone. Run against PostgreSQL (see TestDatabase), this is a move there from another database.
    /// </summary>
    [TestMethod]
    public async Task A_Backup_With_Dates_Without_A_Zone_Can_Be_Restored()
    {
        var (adminClient, adminId) = await RegisterAdminAsync();
        var createdAt = (await GetUserAsync(adminId)).CreatedAt;
        var backup = EditBackup(await ExportBackupAsync(adminClient), json =>
        {
            var edited = Regex.Replace(json, @"(?<=T\d\d:\d\d:\d\d(\.\d+)?)Z", "");
            Assert.AreNotEqual(json, edited, "test precondition: the export marks its dates as UTC");
            return edited;
        });

        var response = await RestoreAsync(adminClient, backup);

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        Assert.AreEqual(createdAt, (await GetUserAsync(adminId)).CreatedAt);
        adminClient.Dispose();
    }

    [TestMethod]
    public async Task Restoring_A_Backup_With_Duplicate_Devices_Keeps_One()
    {
        var (adminClient, adminId) = await RegisterAdminAsync();
        var backup = EditBackup(await ExportBackupAsync(adminClient), json =>
        {
            var data = JsonNode.Parse(json)!;
            var second = data["devices"]![0]!.DeepClone();
            second["id"] = Guid.NewGuid();
            data["devices"]!.AsArray().Add(second);
            return data.ToJsonString();
        });

        var response = await RestoreAsync(adminClient, backup);

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        var (scope, db) = GetDbContext();
        using (scope)
        {
            var devices = await db.Devices.Where(d => d.UserId == Guid.Parse(adminId)).ToListAsync(TestContext.CancellationToken);
            Assert.HasCount(2, devices);
            var kept = devices.Single(d => d.Status != DeviceStatus.Revoked);
            Assert.AreEqual(DeviceKey.Hash(kept.DevicePublicKey), kept.ActiveKeyHash);
        }
        adminClient.Dispose();
    }

    [TestMethod]
    public async Task A_Restore_That_Fails_Half_Way_Changes_Nothing()
    {
        var (adminClient, adminId) = await RegisterAdminAsync();
        var backup = EditBackup(await ExportBackupAsync(adminClient), json =>
        {
            var data = JsonNode.Parse(json)!;
            data["devices"]![0]!["userId"] = Guid.NewGuid();
            return data.ToJsonString();
        });

        // The test server passes the exception on; in production the error handler logs it and answers 500.
        await Assert.ThrowsExactlyAsync<DbUpdateException>(() => RestoreAsync(adminClient, backup));

        Assert.AreEqual("admin@example.com", (await GetUserAsync(adminId)).Email);
        adminClient.Dispose();
    }

    /// <summary>The in-memory test server has no request limit of its own, so this checks what Kestrel is told.</summary>
    [TestMethod]
    public void The_Restore_Endpoint_Accepts_Every_Backup_The_Server_Can_Write()
    {
        var (scope, _) = GetDbContext();
        using (scope)
        {
            var endpoint = scope.ServiceProvider.GetRequiredService<EndpointDataSource>().Endpoints
                .OfType<RouteEndpoint>().Single(e => e.RoutePattern.RawText == "/api/admin/restore");

            Assert.AreEqual(BackupEndpoints.MaxRestoreBytes, endpoint.Metadata.GetMetadata<IRequestSizeLimitMetadata>()?.MaxRequestBodySize);
            Assert.AreEqual(BackupEndpoints.MaxRestoreBytes, endpoint.Metadata.GetMetadata<IFormOptionsMetadata>()?.MultipartBodyLengthLimit);
        }
    }

    // --- Helpers ---

    /// <summary>Changes the data inside a backup, as a different server could have written it.</summary>
    private static byte[] EditBackup(byte[] backup, Func<string, string> edit)
    {
        var (file, key, data) = OpenBackup(backup);
        var json = Encoding.UTF8.GetString(data);
        file["payload"] = Convert.ToBase64String(AesGcmHelper.Encrypt(key, Encoding.UTF8.GetBytes(edit(json))));
        return Encoding.UTF8.GetBytes(file.ToJsonString());
    }

    private async Task<User> GetUserAsync(string id)
    {
        var (scope, db) = GetDbContext();
        using (scope)
            return await db.Users.SingleAsync(u => u.Id == Guid.Parse(id), TestContext.CancellationToken);
    }

    /// <summary>What a new server starts with.</summary>
    private async Task DeleteAllUsersAsync()
    {
        var (scope, db) = GetDbContext();
        using (scope)
        {
            await db.AuditEvents.ExecuteDeleteAsync(TestContext.CancellationToken);
            await db.RecoveryCodes.ExecuteDeleteAsync(TestContext.CancellationToken);
            await db.VaultKeyEnvelopes.ExecuteDeleteAsync(TestContext.CancellationToken);
            await db.RefreshTokens.ExecuteDeleteAsync(TestContext.CancellationToken);
            await db.Devices.ExecuteDeleteAsync(TestContext.CancellationToken);
            await db.Users.ExecuteDeleteAsync(TestContext.CancellationToken);
        }
    }

    private async Task<string> DeviceKeyAsync(string email)
    {
        var (scope, db) = GetDbContext();
        using (scope)
            return (await db.Devices.SingleAsync(d => d.User!.Email == email, TestContext.CancellationToken)).DevicePublicKey!;
    }

    private async Task<AuditEvent> GetRestoreEventAsync()
    {
        var (scope, db) = GetDbContext();
        using (scope)
            return await db.AuditEvents.SingleAsync(e => e.EventType == AuditEvents.BackupRestored, TestContext.CancellationToken);
    }

    public TestContext TestContext { get; set; } = null!;
}
