using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Security;

/// <summary>Without the password, a login must neither reveal which emails have accounts nor change anything.</summary>
[TestClass]
public class LoginEnumerationTests : IntegrationTestBase
{
    [TestMethod]
    public async Task An_Unknown_Email_Keeps_Its_Salt_Like_A_Known_One()
    {
        var first = await GetSaltAsync("nobody@example.com");

        Assert.AreEqual(first, await GetSaltAsync("nobody@example.com"));
        Assert.AreEqual(first, await GetSaltAsync(" NoBody@Example.com "), "Spellings of one email share a salt");
        Assert.AreNotEqual(first, await GetSaltAsync("somebody@example.com"));
        Assert.AreEqual(16, Convert.FromBase64String(first).Length);
    }

    [TestMethod]
    [DataRow(255, 1, 1)]
    [DataRow(20, 201, 1)]
    [DataRow(20, 1, 4097)]
    public async Task Oversized_Details_Are_Refused_And_Not_Stored(int emailLength, int nameLength, int keyLength)
    {
        var response = await Client.PostAsJsonAsync("/api/auth/login", TestDataHelper.CreateLoginRequest(
            new string('a', emailLength), new string('n', nameLength), new string('k', keyLength)));

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
        var (scope, db) = GetDbContext();
        using (scope)
            Assert.AreEqual(0, await db.LoginSessions.CountAsync());
    }

    [TestMethod]
    public async Task A_Login_Without_A_Proof_Creates_Or_Renames_No_Device()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        var key = Convert.ToBase64String(new byte[65]);
        await LoginTestUserAsync(email, "phone", key);
        var before = await DeviceNamesAsync();

        foreach (var (name, publicKey) in new[] { ("stranger", ""), ("renamed", key) })
        {
            var response = await Client.PostAsJsonAsync("/api/auth/login",
                TestDataHelper.CreateLoginRequest(email, name, publicKey));
            response.EnsureSuccessStatusCode();
        }

        CollectionAssert.AreEqual(before, await DeviceNamesAsync());
    }

    [TestMethod]
    [DataRow(null)]
    [DataRow("not base64!")]
    [DataRow("")]
    public async Task Wrong_Login_Proofs_Are_Throttled_The_Same_For_Unknown_Emails(string? malformed)
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);

        CollectionAssert.AreEqual(
            await AnswersToWrongProofsAsync(email, SendLoginProofAsync, malformed),
            await AnswersToWrongProofsAsync("nobody@example.com", SendLoginProofAsync, malformed));
    }

    [TestMethod]
    [DataRow(null)]
    [DataRow("not base64!")]
    [DataRow("")]
    public async Task Wrong_Recovery_Proofs_Are_Throttled_The_Same_For_Unknown_Emails(string? malformed)
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);

        CollectionAssert.AreEqual(
            await AnswersToWrongProofsAsync(email, SendRecoveryProofAsync, malformed),
            await AnswersToWrongProofsAsync("nobody@example.com", SendRecoveryProofAsync, malformed));
    }

    private Task<HttpResponseMessage> SendLoginProofAsync(string email, StepUpProofBody proof) =>
        Client.PostAsJsonAsync("/api/auth/login/complete",
            new { loginSessionId = proof.LoginSessionId, clientProof = proof.ClientProof });

    private Task<HttpResponseMessage> SendRecoveryProofAsync(string email, StepUpProofBody proof) =>
        Client.PostAsJsonAsync("/api/recovery/codes/redeem",
            new { email, recoveryCode = "AAAA-BBBB-CCCC", verifierProof = proof });

    private async Task<List<HttpStatusCode>> AnswersToWrongProofsAsync(
        string email, Func<string, StepUpProofBody, Task<HttpResponseMessage>> send, string? malformed)
    {
        var answers = new List<HttpStatusCode>();
        for (var i = 0; i < 12; i++)
        {
            var proof = await GetStepUpProofAsync(email, wrongPassword: true);
            if (malformed is not null) proof = proof with { ClientProof = malformed };
            answers.Add((await send(email, proof)).StatusCode);
        }

        CollectionAssert.AreEqual(
            Enumerable.Repeat(HttpStatusCode.Unauthorized, 5).Concat(Enumerable.Repeat(HttpStatusCode.TooManyRequests, 7)).ToList(),
            answers);
        return answers;
    }

    private async Task<string> GetSaltAsync(string email)
    {
        var response = await Client.PostAsJsonAsync("/api/auth/login", TestDataHelper.CreateLoginRequest(email));
        response.EnsureSuccessStatusCode();
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        return json.GetProperty("challenge").GetProperty("kdf").GetProperty("salt").GetString()!;
    }

    private async Task<List<string>> DeviceNamesAsync()
    {
        var (scope, db) = GetDbContext();
        using (scope)
            return await db.Devices.Select(d => d.DeviceName).OrderBy(n => n).ToListAsync();
    }
}
