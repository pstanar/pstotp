using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>Client-supplied KDF parameters are bounds-checked wherever the server stores them.</summary>
[TestClass]
public class KdfValidationEndpointTests : IntegrationTestBase
{
    [TestMethod]
    [DataRow("memoryMb", 1)]
    [DataRow("memoryMb", 100_000)]
    [DataRow("iterations", 1)]
    [DataRow("iterations", 1_000)]
    [DataRow("parallelism", 0)]
    [DataRow("parallelism", 64)]
    public async Task Registration_With_Out_Of_Range_Kdf_Is_Rejected_And_Creates_No_Account(string field, int value)
    {
        var email = NewEmail();
        var body = JsonSerializer.SerializeToNode(TestDataHelper.CreateRegisterRequest(email))!;
        body["passwordVerifier"]!["kdf"]![field] = value;

        var response = await Client.PostAsJsonAsync("/api/auth/register", body, TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
        var (scope, db) = GetDbContext();
        using (scope)
        {
            Assert.IsFalse(await db.Users.AnyAsync(u => u.Email == email, TestContext.CancellationToken));
        }
    }

    [TestMethod]
    public async Task Registration_With_A_Non_Argon2id_Algorithm_Or_Short_Salt_Is_Rejected()
    {
        var email = NewEmail();
        var wrongAlgorithm = JsonSerializer.SerializeToNode(TestDataHelper.CreateRegisterRequest(email))!;
        wrongAlgorithm["passwordVerifier"]!["kdf"]!["algorithm"] = "pbkdf2";
        var shortSalt = JsonSerializer.SerializeToNode(TestDataHelper.CreateRegisterRequest(email))!;
        shortSalt["passwordVerifier"]!["kdf"]!["salt"] = Convert.ToBase64String(new byte[4]);

        Assert.AreEqual(HttpStatusCode.BadRequest,
            (await Client.PostAsJsonAsync("/api/auth/register", wrongAlgorithm, TestContext.CancellationToken)).StatusCode);
        Assert.AreEqual(HttpStatusCode.BadRequest,
            (await Client.PostAsJsonAsync("/api/auth/register", shortSalt, TestContext.CancellationToken)).StatusCode);
    }

    [TestMethod]
    public async Task Password_Reset_With_A_Weak_Kdf_Is_Rejected_And_The_Reset_Session_Stays_Usable()
    {
        var email = $"reset-{Guid.NewGuid():N}@example.com";
        await RegisterTestUserAsync(email);
        var sessionId = await VerifiedPasswordResetAsync(email);

        var weak = await Client.PostAsJsonAsync("/api/auth/password/reset/complete", PasswordResetBody(sessionId, memoryMb: 1), TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.BadRequest, weak.StatusCode);

        var ok = await Client.PostAsJsonAsync("/api/auth/password/reset/complete", PasswordResetBody(sessionId), TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, ok.StatusCode);
    }

    public TestContext TestContext { get; set; } = null!;
}
