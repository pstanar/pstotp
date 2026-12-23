using System.Net;
using System.Net.Http.Json;
using PsTotp.Server.Api;
using PsTotp.Server.Domain.Entities;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

[TestClass]
public class ShowResetCodeCommandTests : IntegrationTestBase
{
    [TestMethod]
    public void Email_Is_Taken_From_The_Next_Argument_And_Hidden_From_The_Host()
    {
        Assert.IsTrue(ShowResetCodeCommand.TryParse(
            ["--DataDirectory=/data", "--show-reset-code", "a@example.com", "--urls=http://localhost:1"],
            out var email, out var hostArgs));

        Assert.AreEqual("a@example.com", email);
        CollectionAssert.AreEqual(new[] { "--DataDirectory=/data", "--urls=http://localhost:1" }, hostArgs);
    }

    [TestMethod]
    public void Email_Can_Follow_An_Equals_Sign()
    {
        Assert.IsTrue(ShowResetCodeCommand.TryParse(["--show-reset-code=a@example.com"], out var email, out var hostArgs));

        Assert.AreEqual("a@example.com", email);
        Assert.IsEmpty(hostArgs);
    }

    [TestMethod]
    [DataRow("--show-reset-code")]
    [DataRow("--show-reset-code=")]
    [DataRow("--show-reset-code|--urls=http://localhost:1")]
    public void Missing_Email_Is_Still_The_Command(string args)
    {
        Assert.IsTrue(ShowResetCodeCommand.TryParse(args.Split('|'), out var email, out _));
        Assert.IsNull(email);
    }

    [TestMethod]
    public void Other_Arguments_Are_Left_Alone()
    {
        string[] args = ["--urls=http://localhost:1"];
        Assert.IsFalse(ShowResetCodeCommand.TryParse(args, out _, out var hostArgs));
        CollectionAssert.AreEqual(args, hostArgs);
    }

    [TestMethod]
    public async Task Printed_Code_Is_Accepted_By_The_Server()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        var begin = await BeginPasswordResetAsync(email);

        var (exitCode, output) = await RunAsync(email.ToUpperInvariant());

        Assert.AreEqual(0, exitCode);
        var code = System.Text.RegularExpressions.Regex.Match(output, @"\b\d{6}\b").Value;
        var verify = await Client.PostAsJsonAsync("/api/auth/password/reset/verify",
            new { resetSessionId = begin.GetProperty("resetSessionId").GetString(), verificationCode = code },
            TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, verify.StatusCode);
    }

    [TestMethod]
    public async Task Each_Code_Is_Listed_With_The_Reference_Shown_On_Its_Page()
    {
        var email = NewEmail();
        var ids = new List<string>();
        for (var i = 0; i < 2; i++)
            ids.Add((await BeginPasswordResetAsync(email)).GetProperty("resetSessionId").GetString()!);

        var (_, output) = await RunAsync(email);

        foreach (var id in ids)
        {
            var line = output.Split('\n').Single(l => l.Contains($"reference {id[..8]}", StringComparison.Ordinal));
            Assert.StartsWith(await GetResetCodeAsync(id), line);
        }
    }

    [TestMethod]
    public async Task Only_Usable_Codes_For_That_Email_Are_Printed_Newest_First()
    {
        var email = NewEmail();
        await AddSessionAsync(email, "111111", ageMinutes: 5);
        await AddSessionAsync(email, "222222", ageMinutes: 1);
        await AddSessionAsync(email, "333333", ageMinutes: 16);
        await AddSessionAsync(email, "444444", ageMinutes: 1, completed: true);
        await AddSessionAsync(email, "555555", ageMinutes: 1, failedAttempts: 5);
        await AddSessionAsync(NewEmail(), "666666", ageMinutes: 1);

        var (exitCode, output) = await RunAsync(email);

        Assert.AreEqual(0, exitCode);
        foreach (var hidden in new[] { "333333", "444444", "555555", "666666" })
            Assert.DoesNotContain(hidden, output);
        var newest = output.IndexOf("222222", StringComparison.Ordinal);
        var older = output.IndexOf("111111", StringComparison.Ordinal);
        Assert.IsTrue(newest >= 0 && older > newest, output);
    }

    [TestMethod]
    public async Task No_Active_Reset_Is_An_Error()
    {
        var (exitCode, output) = await RunAsync("nobody@example.com");
        Assert.AreEqual(1, exitCode);
        Assert.Contains("nobody@example.com", output);
    }

    [TestMethod]
    public async Task Missing_Email_Prints_The_Usage()
    {
        var (exitCode, output) = await RunAsync(null);
        Assert.AreEqual(1, exitCode);
        Assert.Contains("--show-reset-code", output);
    }

    private async Task<(int exitCode, string output)> RunAsync(string? email)
    {
        var (scope, db) = GetDbContext();
        using (scope)
        {
            await using var output = new StringWriter();
            return (await ShowResetCodeCommand.RunAsync(db, email, output), output.ToString());
        }
    }

    private async Task AddSessionAsync(
        string email, string code, int ageMinutes, bool completed = false, int failedAttempts = 0)
    {
        var (scope, db) = GetDbContext();
        using (scope)
        {
            var created = DateTime.UtcNow.AddMinutes(-ageMinutes);
            db.PasswordResetSessions.Add(new PasswordResetSession
            {
                Id = Guid.NewGuid(), Email = email, VerificationCode = code, CreatedAt = created,
                ExpiresAt = created.AddMinutes(15), IsCompleted = completed, FailedVerifyAttempts = failedAttempts,
            });
            await db.SaveChangesAsync();
        }
    }

    public TestContext TestContext { get; set; } = null!;
}
