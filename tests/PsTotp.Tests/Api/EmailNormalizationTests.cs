using System.Data.Common;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using PsTotp.Server.Api;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;
using PsTotp.Server.Infrastructure.Services;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>One mailbox is one account, however the address is typed.</summary>
[TestClass]
public class EmailNormalizationTests : IntegrationTestBase
{
    protected override Dictionary<string, string?> GetAdditionalConfig() => new()
    {
        ["Admins:0"] = "Admin@Example.com",
        ["Recovery:HoldPeriodHours"] = "0",
    };

    // --- Requests ---

    [TestMethod]
    [DataRow("Admin@example.com")]
    [DataRow("ADMIN@EXAMPLE.COM")]
    [DataRow(" admin@example.com ")]
    public async Task Another_Spelling_Of_A_Registered_Email_Is_Refused(string variant)
    {
        await RegisterTestUserAsync("admin@example.com");

        var response = await Client.PostAsJsonAsync("/api/auth/register",
            TestDataHelper.CreateRegisterRequest(variant), TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.Conflict, response.StatusCode);
    }

    [TestMethod]
    public async Task Any_Spelling_Signs_In_To_The_Same_Account()
    {
        var (registered, _) = await RegisterTestUserAsync("Admin@Example.com");

        foreach (var spelling in new[] { "admin@example.com", "Admin@Example.com", " ADMIN@example.com" })
        {
            var login = await LoginTestUserAsync(spelling);
            Assert.AreEqual(registered.DeviceId, login.Device.DeviceId, spelling);
            using var request = new HttpRequestMessage(HttpMethod.Get, "/api/admin/users");
            request.Headers.Authorization = new("Bearer", login.AccessToken);
            using var response = await Client.SendAsync(request, TestContext.CancellationToken);
            Assert.AreEqual(HttpStatusCode.OK, response.StatusCode, "The Admins entry matches in any spelling");
        }
    }

    /// <summary>MySQL's default collation finds the account; the other databases don't.</summary>
    [TestMethod]
    public async Task An_Address_That_Differs_By_An_Accent_Is_Another_Mailbox()
    {
        var email = NewEmail();
        var lookalike = email.Replace("example", "ex\u00E1mple", StringComparison.Ordinal);
        await RegisterTestUserAsync(email);

        var sessionId = (await BeginPasswordResetAsync(lookalike)).GetProperty("resetSessionId").GetString();
        var verify = await Client.PostAsJsonAsync("/api/auth/password/reset/verify",
            new { resetSessionId = sessionId, verificationCode = await GetResetCodeAsync(sessionId) }, TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, verify.StatusCode);
        var complete = await Client.PostAsJsonAsync("/api/auth/password/reset/complete", new
        {
            resetSessionId = sessionId,
            newVerifier = new
            {
                verifier = TestDataHelper.NewTestVerifierBase64,
                kdf = new { algorithm = "argon2id", memoryMb = 64, iterations = 3, parallelism = 4, salt = TestDataHelper.TestSaltBase64 },
            },
            newPasswordEnvelope = new { ciphertext = Convert.ToBase64String(new byte[48]), nonce = Convert.ToBase64String(new byte[12]), version = 1 },
        }, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, complete.StatusCode);
        await LoginTestUserAsync(email); // the password is unchanged
    }

    [TestMethod]
    public async Task Password_Reset_And_Recovery_Accept_Any_Spelling()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);

        var begin = await BeginPasswordResetAsync(email.ToUpperInvariant());
        var resetId = begin.GetProperty("resetSessionId").GetString();
        var verify = await Client.PostAsJsonAsync("/api/auth/password/reset/verify",
            new { resetSessionId = resetId, verificationCode = await GetResetCodeAsync(resetId) }, TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, verify.StatusCode);

        var redeem = await Client.PostAsJsonAsync("/api/recovery/codes/redeem", new
        {
            email = email.ToUpperInvariant(),
            recoveryCode = TestDataHelper.TestRecoveryCodes[0],
            verifierProof = await GetStepUpProofAsync(email),
        }, TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, redeem.StatusCode);
    }

    [TestMethod]
    public async Task Failed_Logins_Are_Counted_Together_For_All_Spellings()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);

        HttpStatusCode last = default;
        for (var i = 0; i < 12; i++)
        {
            // A different spelling every time: the bits of i pick the letters to capitalise.
            var spelling = string.Concat(email.Select((c, n) => n < 4 && (i >> n & 1) == 1 ? char.ToUpperInvariant(c) : c));
            var proof = await GetStepUpProofAsync(spelling, wrongPassword: true);
            last = (await Client.PostAsJsonAsync("/api/auth/login/complete", proof, TestContext.CancellationToken)).StatusCode;
        }

        Assert.AreEqual(HttpStatusCode.TooManyRequests, last);
    }

    // --- Admin list ---

    [TestMethod]
    [DataRow("boss@example.com", true)]
    [DataRow("other@example.com", false)]
    [DataRow("Boss@example.com", false, DisplayName = "A spelling that was never normalised is not the listed account")]
    [DataRow("bo\u017F\u017F@example.com", false, DisplayName = "Long s equals s when case is ignored, but it is another mailbox")]
    public void Admin_List_Matches_Only_The_Stored_Spelling(string storedEmail, bool expected)
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Admins:0"] = " BOSS@example.com" }).Build();

        Assert.AreEqual(expected, AdminList.Contains(configuration, storedEmail));
    }

    // --- Existing databases ---

    [TestMethod]
    public async Task Upgrade_Normalizes_Stored_Emails_And_The_User_Can_Still_Sign_In()
    {
        var email = NewEmail();
        var (registered, _) = await RegisterTestUserAsync(email);
        await StoreEmailAsync(registered.UserId, "\u00C9" + email.ToUpperInvariant() + " ");

        await UpgradeAsync();
        await UpgradeAsync(); // running it again changes nothing

        Assert.AreEqual("\u00E9" + email, await GetStoredEmailAsync(registered.UserId));
        var login = await LoginTestUserAsync("\u00E9" + email);
        Assert.AreEqual(registered.DeviceId, login.Device.DeviceId);
    }

    [TestMethod]
    public async Task Upgrade_Stops_On_Duplicates_Names_Them_And_Changes_Nothing()
    {
        var (first, second, email) = await CreateDuplicatesAsync();
        var (third, _) = await RegisterTestUserAsync(NewEmail());
        var untouched = "UPPER-" + NewEmail();
        await StoreEmailAsync(third.UserId, untouched);

        var error = await Assert.ThrowsExactlyAsync<DuplicateEmailException>(UpgradeAsync);

        StringAssert.Contains(error.Message, first.UserId);
        StringAssert.Contains(error.Message, second.UserId);
        StringAssert.Contains(error.Message, RenameAccountCommand.Flag);
        Assert.DoesNotContain(third.UserId, error.Message);
        Assert.AreEqual(email.ToUpperInvariant(), await GetStoredEmailAsync(second.UserId));
        Assert.AreEqual(untouched, await GetStoredEmailAsync(third.UserId));
    }

    [TestMethod]
    public async Task Renaming_One_Duplicate_Lets_The_Upgrade_Finish()
    {
        var (first, second, email) = await CreateDuplicatesAsync();

        var (exitCode, output) = await RenameAsync(second.UserId, "Renamed-" + email);
        Assert.AreEqual(0, exitCode, output);
        await UpgradeAsync();

        Assert.AreEqual(email, await GetStoredEmailAsync(first.UserId));
        Assert.AreEqual("renamed-" + email, await GetStoredEmailAsync(second.UserId));
        await LoginTestUserAsync("renamed-" + email);
    }

    [TestMethod]
    public async Task Renaming_Ends_The_Accounts_Sessions_And_Admin_Role()
    {
        var (registered, _) = await RegisterTestUserAsync("admin@example.com");
        var login = await LoginTestUserAsync("admin@example.com");

        var (exitCode, output) = await RenameAsync(registered.UserId, "someone@example.com");
        Assert.AreEqual(0, exitCode, output);

        var refresh = await Client.PostAsJsonAsync("/api/auth/refresh",
            new { refreshToken = login.RefreshToken }, TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.Unauthorized, refresh.StatusCode);
        var (scope, db) = GetDbContext();
        using (scope)
            Assert.AreEqual(UserRole.User, (await db.Users.SingleAsync(TestContext.CancellationToken)).Role);
    }

    [TestMethod]
    public async Task Renaming_Refuses_A_Taken_Email_An_Unknown_Account_And_Bad_Input()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        var (other, _) = await RegisterTestUserAsync(NewEmail());

        Assert.AreEqual(1, (await RenameAsync(other.UserId, email.ToUpperInvariant())).ExitCode);
        Assert.AreEqual(1, (await RenameAsync(Guid.NewGuid().ToString(), NewEmail())).ExitCode);
        Assert.AreEqual(1, (await RenameAsync("not-an-id", NewEmail())).ExitCode);
        Assert.AreEqual(1, (await RenameAsync(other.UserId, "not-an-email")).ExitCode);
        Assert.AreEqual(1, (await RenameAsync(other.UserId, null)).ExitCode);
    }

    [TestMethod]
    public void Rename_Arguments_Are_Hidden_From_The_Host()
    {
        Assert.IsTrue(RenameAccountCommand.TryParse(
            ["--DataDirectory=/data", "--rename-account", "id", "a@example.com", "--urls=http://localhost:1"],
            out var id, out var email, out var hostArgs));
        Assert.AreEqual("id", id);
        Assert.AreEqual("a@example.com", email);
        CollectionAssert.AreEqual(new[] { "--DataDirectory=/data", "--urls=http://localhost:1" }, hostArgs);

        Assert.IsTrue(RenameAccountCommand.TryParse(["--rename-account", "id", "--x"], out _, out email, out hostArgs));
        Assert.IsNull(email);
        CollectionAssert.AreEqual(new[] { "--x" }, hostArgs);

        Assert.IsFalse(RenameAccountCommand.TryParse(["--x"], out _, out _, out _));
    }

    [TestMethod]
    public async Task A_Backup_With_Duplicate_Emails_Is_Rejected_With_The_Reason()
    {
        var (admin, _) = await RegisterAdminAsync();
        var (_, _, email) = await CreateDuplicatesAsync();
        var backup = await admin.PostAsJsonAsync("/api/admin/backup", new { password = "p" }, TestContext.CancellationToken);
        using var form = new MultipartFormDataContent
        {
            { new ByteArrayContent(await backup.Content.ReadAsByteArrayAsync(TestContext.CancellationToken)), "file", "backup.json" },
            { new StringContent("p"), "password" },
        };

        var response = await admin.PostAsync("/api/admin/restore", form, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.CancellationToken);
        StringAssert.Contains(body.GetProperty("error").GetString(), email);
    }

    // --- Helpers ---

    /// <summary>Two accounts whose emails differ only by case, as an older server could store them.</summary>
    private async Task<(RegisterResult First, RegisterResult Second, string Email)> CreateDuplicatesAsync()
    {
        var email = NewEmail();
        var (first, _) = await RegisterTestUserAsync(email);
        var (second, _) = await RegisterTestUserAsync(NewEmail());
        try
        {
            await StoreEmailAsync(second.UserId, email.ToUpperInvariant());
        }
        catch (DbException)
        {
            // SQL Server and MySQL compare without case, so the unique index never let such a pair in.
            Assert.Inconclusive("This provider can't hold emails that differ only by case.");
        }
        return (first, second, email);
    }

    /// <summary>Writes the column as is, past the entity's own normalisation.</summary>
    private async Task StoreEmailAsync(string userId, string email)
    {
        var (scope, db) = GetDbContext();
        using (scope)
            await db.Users.Where(u => u.Id == Guid.Parse(userId))
                .ExecuteUpdateAsync(s => s.SetProperty(u => u.Email, email), TestContext.CancellationToken);
    }

    private async Task<string> GetStoredEmailAsync(string userId)
    {
        var (scope, db) = GetDbContext();
        using (scope)
            return await db.Users.Where(u => u.Id == Guid.Parse(userId)).Select(u => u.Email).SingleAsync(TestContext.CancellationToken);
    }

    private async Task UpgradeAsync()
    {
        var (scope, db) = GetDbContext();
        using (scope)
            await DatabaseUpgrade.RunAsync(db);
    }

    private async Task<(int ExitCode, string Output)> RenameAsync(string id, string? email)
    {
        var (scope, db) = GetDbContext();
        using (scope)
        {
            await using var output = new StringWriter();
            return (await RenameAccountCommand.RunAsync(db, id, email, output), output.ToString());
        }
    }

    public TestContext TestContext { get; set; } = null!;
}
