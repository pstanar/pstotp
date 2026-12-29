using System.Net;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Api;
using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Application.DTOs;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Security;

/// <summary>A sign-in counts for a device only if it holds the private half of that device's key.</summary>
[TestClass]
public class DeviceProofSignInTests : IntegrationTestBase
{
    private const string NotProven = "This device could not prove its identity.";

    [TestMethod]
    public async Task A_Copied_Public_Key_Does_Not_Sign_In()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        var challenge = await BeginAsync(email);

        // The caller has the public key and the password, but only a private key of their own.
        var forged = DeviceProof.Compute(TestDeviceKeys.Get(NewDeviceKey()),
            Convert.FromBase64String(challenge.DeviceChallenge!.PublicKey), DeviceProof.Login, Guid.Parse(challenge.LoginSessionId),
            Convert.FromBase64String(challenge.DeviceChallenge.PublicKey), Convert.FromBase64String(TestDataHelper.TestDevicePublicKey));
        var response = await CompleteAsync(challenge, new DeviceProofDto(1, Convert.ToBase64String(forged)));

        var body = await AssertErrorAsync(response, HttpStatusCode.Forbidden, NotProven);
        Assert.IsFalse(body.TryGetProperty("accessToken", out _));
        Assert.IsFalse(body.TryGetProperty("envelopes", out _));
        var (scope, db) = GetDbContext();
        using (scope)
        {
            Assert.AreEqual(1, await db.Devices.CountAsync(TestContext.CancellationToken));
            var failed = await db.AuditEvents.SingleAsync(e => e.EventType == AuditEvents.LoginFailed, TestContext.CancellationToken);
            StringAssert.Contains(failed.EventData, "device_proof");
            Assert.IsNull((await db.Users.SingleAsync(TestContext.CancellationToken)).LastLoginAt);
        }
        // The challenge is used up.
        Assert.AreEqual(HttpStatusCode.Unauthorized, (await CompleteAsync(challenge, LoginDeviceProof(challenge))).StatusCode);
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task A_Missing_Proof_Is_Refused_Before_The_Password_Is_Checked(bool wrongPassword)
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        var proof = await GetStepUpProofAsync(email, wrongPassword);

        var response = await Client.PostAsJsonAsync("/api/auth/login/complete",
            new { proof.LoginSessionId, proof.ClientProof }, TestContext.CancellationToken);

        await AssertErrorAsync(response, HttpStatusCode.BadRequest, "Update the app to sign in to this server.");
    }

    [TestMethod]
    public async Task A_Proof_From_Another_Session_Is_Refused()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        var earlier = await BeginAsync(email);
        var challenge = await BeginAsync(email);

        var response = await CompleteAsync(challenge, LoginDeviceProof(earlier));

        await AssertErrorAsync(response, HttpStatusCode.Forbidden, NotProven);
    }

    [TestMethod]
    public async Task A_Pending_Device_Has_To_Prove_Its_Key_Too()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        var key = NewDeviceKey();
        var challenge = await BeginAsync(email, key);

        var response = await CompleteAsync(challenge, LoginDeviceProof(challenge, NewDeviceKey()));

        await AssertErrorAsync(response, HttpStatusCode.Forbidden, NotProven);
        Assert.AreEqual("pending", (await LoginTestUserAsync(email, "Phone", key)).Device.Status);
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task A_Sign_In_Without_A_Usable_Key_Is_Refused(bool offCurve)
    {
        var point = Convert.FromBase64String(NewDeviceKey());
        point[64] ^= 1;

        var response = await Client.PostAsJsonAsync("/api/auth/login",
            TestDataHelper.CreateLoginRequest(NewEmail(), devicePublicKey: offCurve ? Convert.ToBase64String(point) : ""),
            TestContext.CancellationToken);

        await AssertErrorAsync(response, HttpStatusCode.BadRequest, "The device key is missing or malformed");
    }

    [TestMethod]
    public async Task An_Unknown_Email_Gets_A_Challenge_Of_The_Same_Shape()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);

        var known = (await BeginAsync(email)).DeviceChallenge;
        var unknown = (await BeginAsync(NewEmail())).DeviceChallenge;

        Assert.AreEqual(1, known!.Version);
        Assert.AreEqual(known.Version, unknown!.Version);
        Assert.IsTrue(DeviceKey.TryDecode(known.PublicKey, out _));
        Assert.IsTrue(DeviceKey.TryDecode(unknown.PublicKey, out _));
        Assert.AreNotEqual(known.PublicKey, unknown.PublicKey);
    }

    /// <summary>Access tokens outlast an upgrade by some minutes, and older servers gave them out without a proof.</summary>
    [TestMethod]
    public async Task Approving_A_Device_Does_Not_Approve_Its_Token_From_An_Older_Server()
    {
        var email = NewEmail();
        var (registered, owner) = await RegisterTestUserAsync(email);
        var deviceId = (await LoginTestUserAsync(email, "Phone", NewDeviceKey())).Device.DeviceId;
        var older = CreateClientWithRawClaims(registered.UserId, deviceId, email, tokenVersion: null);
        var current = CreateClientWithRawClaims(registered.UserId, deviceId, email);

        var approved = await owner.PostAsJsonAsync($"/api/devices/{deviceId}/approve",
            new { approvalRequestId = deviceId, deviceEnvelope = new { ciphertext = Convert.ToBase64String(new byte[48]), nonce = Convert.ToBase64String(new byte[12]), version = 1 } },
            TestContext.CancellationToken);

        Assert.AreEqual(HttpStatusCode.OK, approved.StatusCode);
        Assert.AreEqual(HttpStatusCode.OK, (await current.GetAsync("/api/vault", TestContext.CancellationToken)).StatusCode);
        Assert.AreEqual(HttpStatusCode.Unauthorized, (await older.GetAsync("/api/vault", TestContext.CancellationToken)).StatusCode);
    }

    /// <summary>It started before an upgrade, so it has no challenge. The client can only start again.</summary>
    [TestMethod]
    public async Task A_Sign_In_Without_A_Challenge_Has_To_Start_Again()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        var challenge = await BeginAsync(email);
        var (scope, db) = GetDbContext();
        using (scope)
            await db.LoginSessions.ExecuteUpdateAsync(
                s => s.SetProperty(x => x.DeviceChallengeKey, (byte[]?)null), TestContext.CancellationToken);

        var response = await CompleteAsync(challenge, LoginDeviceProof(challenge));

        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    // --- Helpers ---

    private async Task<LoginChallengeResult> BeginAsync(string email, string? deviceKey = null)
    {
        var response = await Client.PostAsJsonAsync("/api/auth/login",
            TestDataHelper.CreateLoginRequest(email, devicePublicKey: deviceKey), TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<LoginChallengeResult>(JsonOptions, TestContext.CancellationToken))!;
    }

    private Task<HttpResponseMessage> CompleteAsync(LoginChallengeResult challenge, DeviceProofDto? deviceProof) =>
        Client.PostAsJsonAsync("/api/auth/login/complete", new
        {
            loginSessionId = challenge.LoginSessionId,
            clientProof = TestDataHelper.ComputeClientProof(
                Convert.FromBase64String(challenge.Challenge.Nonce), Guid.Parse(challenge.LoginSessionId)),
            deviceProof,
        }, TestContext.CancellationToken);

    public TestContext TestContext { get; set; } = null!;
}
