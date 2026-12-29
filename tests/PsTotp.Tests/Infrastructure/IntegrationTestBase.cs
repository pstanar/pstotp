using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.IdentityModel.Tokens;
using PsTotp.Server.Application;
using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Application.DTOs;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Tests.Infrastructure;

[TestClass]
public abstract class IntegrationTestBase
{
    private WebApplicationFactory<Program> _factory = null!;
    private TestDatabase _database = null!;

    protected HttpClient Client { get; private set; } = null!;

    protected static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
    };

    [TestInitialize]
    public void TestSetUp()
    {
        _database = CreateDatabase();

        _factory = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseEnvironment("Testing");

                builder.ConfigureAppConfiguration((_, config) =>
                {
                    var settings = new Dictionary<string, string?>
                    {
                        ["DatabaseProvider"] = "PostgreSQL",
                        ["ConnectionStrings:PsTotpDb"] = "Host=dummy",
                        ["Jwt:Secret"] = PsTotpWebApplicationFactory.TestJwtSecret,
                        ["Jwt:Issuer"] = "pstotp",
                        ["Jwt:Audience"] = "pstotp",
                        ["Fido2:ServerDomain"] = "localhost",
                        ["Fido2:Origins:0"] = "http://localhost",
                        ["Serilog:MinimumLevel:Default"] = "Fatal",
                    };
                    foreach (var kv in GetAdditionalConfig())
                        settings[kv.Key] = kv.Value;
                    config.AddInMemoryCollection(settings);
                });

                builder.ConfigureTestServices(services =>
                {
                    // In-memory TestServer leaves Connection.RemoteIpAddress
                    // null, which makes IP-keyed rate limits skip in tests.
                    // Synthesize a loopback so the existing
                    // UseForwardedHeaders pipeline sees a "known proxy"
                    // and downstream endpoints see a stable client IP.
                    // Slot the middleware in via IStartupFilter so it
                    // runs BEFORE App.Configure's pipeline.
                    services.AddTransient<IStartupFilter, TestRemoteIpStartupFilter>();

                    // Replace the database with the test one (SQLite by default; see TestDatabase)
                    services.RemoveAll<AppDbContext>();
                    services.RemoveAll<DbContextOptions<AppDbContext>>();
                    services.RemoveAll<DbContextOptions>();

                    services.AddSingleton(ConfigureDatabase(_database.Options));

                    // The Fido2:* settings above are read when the services are registered, before these test overrides apply, so
                    // they would come from whatever optional local settings files the machine has. Pin them.
                    services.PostConfigure<Fido2NetLib.Fido2Configuration>(options =>
                    {
                        options.RPID = SoftwareAuthenticator.RpId;
                        options.Origins = new HashSet<string> { SoftwareAuthenticator.Origin };
                    });
                    services.AddScoped<AppDbContext>();

                    // Override JWT validation to use our test secret
                    var testKey = new SymmetricSecurityKey(
                        Convert.FromBase64String(PsTotpWebApplicationFactory.TestJwtSecret));
                    services.PostConfigure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, opt =>
                    {
                        opt.TokenValidationParameters.IssuerSigningKey = testKey;
                    });
                });
            });

        // Create schema
        using var scope = _factory.Services.CreateScope();
        TestDatabase.CreateSchema(scope.ServiceProvider.GetRequiredService<AppDbContext>());

        Client = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
        });
    }

    [TestCleanup]
    public void TestTearDown()
    {
        // Null-safe: MSTest still runs the cleanup when the setup threw half-way, and the database must go either way.
        Client?.Dispose();
        _factory?.Dispose();
        _database?.Dispose();
    }

    protected virtual Dictionary<string, string?> GetAdditionalConfig() => new();

    private protected virtual TestDatabase CreateDatabase() => new();

    /// <summary>Lets a test class change how the server reaches the database, for example to watch its commands.</summary>
    protected virtual DbContextOptions<AppDbContext> ConfigureDatabase(DbContextOptions<AppDbContext> options) => options;

    protected (IServiceScope scope, AppDbContext db) GetDbContext()
    {
        var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        return (scope, db);
    }

    /// <summary>Starts a password reset and returns the server's answer.</summary>
    /// <param name="devicePublicKey">The device's key: the registered one by default, none if empty.</param>
    protected async Task<JsonElement> BeginPasswordResetAsync(string email, string? devicePublicKey = null)
    {
        object body = devicePublicKey == ""
            ? new { email }
            : TestDataHelper.CreateLoginRequest(email, devicePublicKey: devicePublicKey);
        var response = await Client.PostAsJsonAsync("/api/auth/password/reset/begin", body);
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    /// <summary>The code of a password reset, which the server doesn't put in the response.</summary>
    protected async Task<string> GetResetCodeAsync(string? resetSessionId)
    {
        var (scope, db) = GetDbContext();
        using (scope)
            return (await db.PasswordResetSessions.SingleAsync(s => s.Id == Guid.Parse(resetSessionId!))).VerificationCode;
    }

    /// <summary>Makes the in-memory server report these listen addresses; it has none of its own.</summary>
    protected void SetListenAddresses(params string[] addresses)
    {
        var feature = new ServerAddressesFeature();
        foreach (var address in addresses) feature.Addresses.Add(address);
        _factory.Server.Features.Set<IServerAddressesFeature>(feature);
    }

    protected HttpClient CreateAuthenticatedClient(Guid userId, string email, Guid deviceId, string? role = null)
    {
        var token = GenerateTestJwt(userId, email, deviceId, role);
        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
        });
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }

    /// <summary>
    /// Build a Bearer-authenticated client whose JWT carries the exact
    /// claims provided — null values mean "omit the claim entirely",
    /// non-Guid strings mean "claim is present but malformed". Lets tests
    /// exercise the JWT-validation claim checks
    /// (<c>JwtBearerEvents.OnTokenValidated</c> in
    /// <c>AppBuilder.ConfigureAuthentication</c>) and the helper-level
    /// defence-in-depth paths without having to forge a JWT by hand.
    /// </summary>
    protected HttpClient CreateClientWithRawClaims(string? sub, string? deviceId, string? email = "raw@example.com",
        string? tokenVersion = SharedConstants.TokenVersion)
    {
        var key = new SymmetricSecurityKey(
            Convert.FromBase64String(PsTotpWebApplicationFactory.TestJwtSecret));
        var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
        };
        if (sub is not null) claims.Add(new Claim(JwtRegisteredClaimNames.Sub, sub));
        if (deviceId is not null) claims.Add(new Claim("device_id", deviceId));
        if (email is not null) claims.Add(new Claim(JwtRegisteredClaimNames.Email, email));
        if (tokenVersion is not null) claims.Add(new Claim(SharedConstants.TokenVersionClaim, tokenVersion));

        var token = new JwtSecurityToken(
            issuer: "pstotp",
            audience: "pstotp",
            claims: claims,
            expires: DateTime.UtcNow.AddMinutes(15),
            signingCredentials: credentials);
        var jwt = new JwtSecurityTokenHandler().WriteToken(token);

        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
        });
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", jwt);
        return client;
    }

    protected async Task<(RegisterResult result, HttpClient client)> RegisterTestUserAsync(string? email = null)
    {
        email ??= $"test-{Guid.NewGuid():N}@example.com";
        var request = TestDataHelper.CreateRegisterRequest(email);

        var response = await Client.PostAsJsonAsync("/api/auth/register", request);
        response.EnsureSuccessStatusCode();

        var json = await response.Content.ReadFromJsonAsync<RegisterResult>(JsonOptions);
        Assert.IsNotNull(json);

        Assert.IsFalse(string.IsNullOrEmpty(json.AccessToken), "Register should return AccessToken for mobile client");

        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
        });
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", json.AccessToken);

        return (json, client);
    }

    protected async Task<LoginResult> LoginTestUserAsync(string email, string? deviceName = null, string? devicePublicKey = null)
    {
        devicePublicKey ??= deviceName is null or "Test Device" ? TestDataHelper.TestDevicePublicKey : NewDeviceKey();
        var loginRequest = TestDataHelper.CreateLoginRequest(email, deviceName, devicePublicKey);
        var challengeResponse = await Client.PostAsJsonAsync("/api/auth/login", loginRequest);
        challengeResponse.EnsureSuccessStatusCode();

        var challenge = await challengeResponse.Content.ReadFromJsonAsync<LoginChallengeResult>(JsonOptions);
        Assert.IsNotNull(challenge);

        var nonce = Convert.FromBase64String(challenge.Challenge.Nonce);
        var proof = TestDataHelper.ComputeClientProof(nonce, Guid.Parse(challenge.LoginSessionId));

        var completeRequest = new { loginSessionId = challenge.LoginSessionId, clientProof = proof, deviceProof = LoginDeviceProof(challenge, devicePublicKey) };
        var completeResponse = await Client.PostAsJsonAsync("/api/auth/login/complete", completeRequest);
        completeResponse.EnsureSuccessStatusCode();

        var result = await completeResponse.Content.ReadFromJsonAsync<LoginResult>(JsonOptions);
        Assert.IsNotNull(result);

        return result;
    }

    /// <summary>What the device sends to finish a sign-in; <paramref name="devicePublicKey"/> is the registered one by default.</summary>
    protected static DeviceProofDto? LoginDeviceProof(LoginChallengeResult challenge, string? devicePublicKey = null) =>
        TestDeviceKeys.Prove(devicePublicKey ?? TestDataHelper.TestDevicePublicKey, challenge.DeviceChallenge,
            DeviceProof.Login, Guid.Parse(challenge.LoginSessionId));

    /// <summary>The <c>deviceChallenge</c> in a response, if it has one.</summary>
    protected static DeviceChallengeDto? DeviceChallengeIn(JsonElement body) =>
        body.TryGetProperty("deviceChallenge", out var challenge) ? challenge.Deserialize<DeviceChallengeDto>(JsonOptions) : null;

    /// <summary>A unique, valid email address for a throwaway test account.</summary>
    protected static string NewEmail() => $"test-{Guid.NewGuid():N}@example.com";

    /// <summary>Approves a device from <paramref name="approver"/>'s one, with an envelope that is well-formed but opens nothing.</summary>
    protected static Task<HttpResponseMessage> ApproveDeviceAsync(HttpClient approver, object deviceId, object? envelope = null, string? type = "code") =>
        approver.PostAsJsonAsync($"/api/devices/{deviceId}/approve", new
        {
            approvalRequestId = deviceId,
            approvalAuth = type is null ? null : new { type },
            deviceEnvelope = envelope ?? NewEnvelope(),
        });

    protected static object NewEnvelope() => new
    {
        ciphertext = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)),
        nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(12)),
        version = 1,
    };

    /// <summary>
    /// Registers admin@example.com and returns a client authenticated as an admin. The test class must list that
    /// address under <c>Admins:0</c> in <see cref="GetAdditionalConfig"/>.
    /// </summary>
    protected async Task<(HttpClient adminClient, string adminUserId)> RegisterAdminAsync()
    {
        var (result, client) = await RegisterTestUserAsync("admin@example.com");
        client.Dispose();
        return (CreateAuthenticatedClient(
            Guid.Parse(result.UserId), "admin@example.com", Guid.Parse(result.DeviceId), "Admin"), result.UserId);
    }

    protected const string BackupPassword = "BackupPassw0rd!";

    protected static async Task<byte[]> ExportBackupAsync(HttpClient adminClient)
    {
        var response = await adminClient.PostAsJsonAsync("/api/admin/backup", new { password = BackupPassword });
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsByteArrayAsync();
    }

    /// <summary>A backup file's parts: the file itself, the key its password gives, and the data inside.</summary>
    protected static (JsonNode File, byte[] Key, byte[] Data) OpenBackup(byte[] backup)
    {
        var file = JsonNode.Parse(backup)!;
        var key = Argon2Kdf.DeriveKey(Encoding.UTF8.GetBytes(BackupPassword),
            Convert.FromBase64String((string)file["salt"]!), KdfConfig.Default);
        return (file, key, AesGcmHelper.Decrypt(key, Convert.FromBase64String((string)file["payload"]!)));
    }

    protected static async Task<HttpResponseMessage> RestoreAsync(HttpClient adminClient, byte[] backup)
    {
        using var form = new MultipartFormDataContent
        {
            { new ByteArrayContent(backup), "file", "backup.json" },
            { new StringContent(BackupPassword), "password" },
        };
        return await adminClient.PostAsync("/api/admin/restore", form);
    }

    /// <summary>
    /// Asserts a rejected recovery change left the account as registered: no recovery code replaced, and the
    /// original recovery envelope still the only active one.
    /// </summary>
    protected async Task AssertRecoveryUntouchedAsync(Guid userId)
    {
        var (scope, db) = GetDbContext();
        using (scope)
        {
            Assert.AreEqual(0, await db.RecoveryCodes.CountAsync(c => c.UserId == userId && c.ReplacedAt != null));
            var envelopes = await db.VaultKeyEnvelopes
                .Where(e => e.UserId == userId && e.EnvelopeType == EnvelopeType.Recovery).ToListAsync();
            Assert.AreEqual(1, envelopes.Count);
            Assert.IsNull(envelopes[0].RevokedAt);
        }
    }

    /// <summary>
    /// Requests a login challenge for <paramref name="email"/> and answers it: the step-up proof that
    /// password change, recovery-code regeneration and recovery redemption require. It also works for a sign-in. With
    /// <paramref name="wrongPassword"/> the proof is computed from a different verifier.
    /// </summary>
    protected async Task<StepUpProofBody> GetStepUpProofAsync(string email, bool wrongPassword = false)
    {
        var response = await Client.PostAsJsonAsync("/api/auth/login", TestDataHelper.CreateLoginRequest(email));
        response.EnsureSuccessStatusCode();
        var challenge = await response.Content.ReadFromJsonAsync<LoginChallengeResult>(JsonOptions);
        Assert.IsNotNull(challenge);

        var nonce = Convert.FromBase64String(challenge.Challenge.Nonce);
        var sessionId = Guid.Parse(challenge.LoginSessionId);
        var proof = wrongPassword
            ? TestDataHelper.ComputeClientProofWith(TestDataHelper.NewTestVerifier, nonce, sessionId)
            : TestDataHelper.ComputeClientProof(nonce, sessionId);
        return new StepUpProofBody(challenge.LoginSessionId, proof, LoginDeviceProof(challenge));
    }

    protected static string NewDeviceKey() => TestDeviceKeys.New();

    protected async Task<HttpResponseMessage> RedeemRecoveryCodeAsync(string email, string code, bool wrongPassword = false) =>
        await Client.PostAsJsonAsync("/api/recovery/codes/redeem", new
        {
            email,
            recoveryCode = code,
            verifierProof = await GetStepUpProofAsync(email, wrongPassword),
        });

    /// <summary>Starts or resumes a recovery, which has to work, and returns its session ID.</summary>
    protected async Task<Guid> StartRecoveryAsync(string email, int codeIndex = 0)
    {
        var response = await RedeemRecoveryCodeAsync(email, TestDataHelper.TestRecoveryCodes[codeIndex]);
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("recoverySessionId").GetGuid();
    }

    protected Task<HttpResponseMessage> GetRecoveryMaterialAsync(Guid sessionId, string? deviceKey = null) =>
        Client.PostAsJsonAsync($"/api/recovery/session/{sessionId}/material", new
        {
            replacementDevice = new { deviceName = "Phone", platform = "test", clientType = "mobile", devicePublicKey = deviceKey ?? NewDeviceKey() },
        });

    /// <summary>Body of <c>POST /account/password/change</c>.</summary>
    protected static object PasswordChangeBody(
        StepUpProofBody proof, int memoryMb = 64, int iterations = 3, int parallelism = 4)
    {
        var envelope = new
        {
            ciphertext = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)),
            nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(12)),
            version = 1,
        };
        return new
        {
            currentProof = proof,
            newVerifier = new
            {
                verifier = TestDataHelper.NewTestVerifierBase64,
                kdf = new { algorithm = "argon2id", memoryMb, iterations, parallelism, salt = TestDataHelper.TestSaltBase64 },
            },
            newPasswordEnvelope = envelope,
            newRecoveryEnvelope = envelope,
        };
    }

    /// <summary>Body of <c>POST /auth/password/reset/complete</c>.</summary>
    protected static JsonObject PasswordResetBody(string? resetSessionId, int memoryMb = 64)
    {
        static JsonObject Envelope() => new()
        {
            ["ciphertext"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)),
            ["nonce"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(12)),
            ["version"] = 1,
        };
        return new JsonObject
        {
            ["resetSessionId"] = resetSessionId,
            ["newVerifier"] = new JsonObject
            {
                ["verifier"] = TestDataHelper.NewTestVerifierBase64,
                ["kdf"] = new JsonObject
                {
                    ["algorithm"] = "argon2id", ["memoryMb"] = memoryMb, ["iterations"] = 3, ["parallelism"] = 4,
                    ["salt"] = TestDataHelper.TestSaltBase64,
                },
            },
            ["newPasswordEnvelope"] = Envelope(),
            ["newRecoveryEnvelope"] = Envelope(),
        };
    }

    /// <summary>Starts a password reset and enters its code; returns the reset session's id.</summary>
    /// <param name="devicePublicKey">As in <see cref="BeginPasswordResetAsync"/>.</param>
    protected async Task<string> VerifiedPasswordResetAsync(string email, string? devicePublicKey = null)
    {
        var begin = await BeginPasswordResetAsync(email, devicePublicKey);
        var sessionId = begin.GetProperty("resetSessionId").GetString()!;
        var deviceProof = devicePublicKey == "" ? null : ResetDeviceProof(begin, devicePublicKey);
        var verify = await Client.PostAsJsonAsync("/api/auth/password/reset/verify",
            new { resetSessionId = sessionId, verificationCode = await GetResetCodeAsync(sessionId), deviceProof });
        verify.EnsureSuccessStatusCode();
        return sessionId;
    }

    /// <summary>What the device sends along with the code of a password reset.</summary>
    protected static DeviceProofDto? ResetDeviceProof(JsonElement begin, string? devicePublicKey = null) =>
        TestDeviceKeys.Prove(devicePublicKey ?? TestDataHelper.TestDevicePublicKey, DeviceChallengeIn(begin),
            DeviceProof.PasswordReset, begin.GetProperty("resetSessionId").GetGuid());

    protected static async Task<JsonElement> AssertErrorAsync(HttpResponseMessage response, HttpStatusCode status, string error)
    {
        Assert.AreEqual(status, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.AreEqual(error, body.GetProperty("error").GetString());
        return body;
    }

    /// <summary>Body of <c>POST /recovery/codes/regenerate</c>; <paramref name="hashes"/> defaults to eight new ones.</summary>
    protected static object RegenerateBody(StepUpProofBody? proof, List<string>? hashes = null) => new
    {
        rotatedRecovery = new
        {
            recoveryEnvelopeCiphertext = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)),
            recoveryEnvelopeNonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(12)),
            recoveryEnvelopeVersion = 1,
            recoveryCodeHashes = hashes ?? Enumerable.Range(0, 8)
                .Select(_ => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))).ToList(),
        },
        currentProof = proof,
    };

    private static string GenerateTestJwt(Guid userId, string email, Guid deviceId, string? role = null)
    {
        var key = new SymmetricSecurityKey(
            Convert.FromBase64String(PsTotpWebApplicationFactory.TestJwtSecret));
        var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, userId.ToString()),
            new(JwtRegisteredClaimNames.Email, email),
            new("device_id", deviceId.ToString()),
            new(SharedConstants.TokenVersionClaim, SharedConstants.TokenVersion),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
        };

        if (!string.IsNullOrEmpty(role))
            claims.Add(new Claim(ClaimTypes.Role, role));

        var token = new JwtSecurityToken(
            issuer: "pstotp",
            audience: "pstotp",
            claims: claims,
            expires: DateTime.UtcNow.AddMinutes(15),
            signingCredentials: credentials);

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    /// <summary>
    /// Fills <c>Connection.RemoteIpAddress</c> with a loopback when the
    /// TestServer pipe has left it null. Runs ahead of every other
    /// middleware so <c>UseForwardedHeaders</c> sees a trusted source.
    /// </summary>
    private sealed class TestRemoteIpStartupFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) =>
            app =>
            {
                app.Use(async (ctx, nextMw) =>
                {
                    ctx.Connection.RemoteIpAddress ??= IPAddress.Loopback;
                    await nextMw();
                });
                next(app);
            };
    }

    // --- Result DTOs ---

    protected sealed record StepUpProofBody(string LoginSessionId, string ClientProof, DeviceProofDto? DeviceProof);
    protected sealed record RegisterResult(string UserId, string DeviceId, string? AccessToken, string? RefreshToken);
    protected sealed record LoginChallengeResult(string LoginSessionId, LoginChallengeData Challenge, DeviceChallengeDto? DeviceChallenge);
    protected sealed record LoginChallengeData(string Nonce, KdfData Kdf);
    protected sealed record KdfData(string Algorithm, int MemoryMb, int Iterations, int Parallelism, string Salt);
    protected sealed record LoginResult(string? AccessToken, string? RefreshToken, LoginDeviceData Device, LoginEnvelopesData? Envelopes, string? ApprovalRequestId);
    protected sealed record LoginDeviceData(string DeviceId, string Status, bool PersistentKeyAllowed);
    protected sealed record LoginEnvelopesData(EnvelopeData? Password, EnvelopeData? Device);
    protected sealed record EnvelopeData(string Ciphertext, string Nonce, int Version);
}
