using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Application.DTOs;
using PsTotp.Server.Application.Services;
using PsTotp.Server.Domain;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;
using PsTotp.Server.Infrastructure.Services;

namespace PsTotp.Server.Api.EndPoints;

public static class LoginEndpoints
{
    public static async Task<IResult> Login(
        LoginRequest request,
        AppDbContext db,
        IConfiguration configuration)
    {
        if ((SignInGuard.CheckEmail(request.Email) ?? SignInGuard.CheckDevice(request.Device)) is { } badRequest)
            return badRequest;

        request = request with { Email = EmailAddress.Normalize(request.Email) };
        var user = await db.Users.FindByEmailAsync(request.Email);
        var nonce = PasswordVerifier.GenerateNonce();
        var sessionId = Guid.NewGuid();

        var kdfConfig = user != null
            ? JsonSerializer.Deserialize<KdfConfigDto>(user.PasswordKdfConfig)!
            : DecoyKdfConfig(configuration, request.Email);

        var deviceChallengeKey = DeviceProof.NewKey();

        // Nothing but the session: no password has been proven yet
        db.LoginSessions.Add(new LoginSession
        {
            Id = sessionId,
            Email = request.Email,
            Nonce = nonce,
            CreatedAt = DateTime.UtcNow,
            ExpiresAt = DateTime.UtcNow.AddMinutes(5),
            DeviceJson = JsonSerializer.Serialize(request.Device),
            DeviceChallengeKey = deviceChallengeKey,
        });
        await db.SaveChangesAsync();

        return Results.Ok(new LoginChallengeResponse(
            sessionId,
            new LoginChallenge(Convert.ToBase64String(nonce), kdfConfig),
            DeviceProof.Challenge(deviceChallengeKey)));
    }

    public static async Task<IResult> CompleteLogin(
        LoginCompleteRequest request,
        AppDbContext db,
        ITokenService tokenService,
        IAuditService audit,
        IRateLimiter rateLimiter,
        IConfiguration configuration,
        HttpContext httpContext)
    {
        if (request.DeviceProof is null)
            return Results.BadRequest(new { Error = AuthConstants.ErrorUpdateToSignIn });

        var session = await db.LoginSessions.FirstOrDefaultAsync(s =>
            s.Id == request.LoginSessionId && !s.IsCompleted && s.ExpiresAt > DateTime.UtcNow);

        if (session is null)
            return Results.Unauthorized();

        if (rateLimiter.IsRateLimited(session.Email, Application.SharedConstants.RateLimitLogin))
            return Results.StatusCode(429);

        var user = await db.Users.FindByEmailAsync(session.Email);
        if (user is null || !StepUpProof.IsValid(user, session, request.ClientProof))
        {
            // An unknown email is throttled and answered like a wrong proof
            rateLimiter.RecordAttempt(session.Email, Application.SharedConstants.RateLimitLogin);
            if (user is not null)
            {
                audit.LogEvent(AuditEvents.LoginFailed, user.Id,
                    eventData: new { user.Email },
                    ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());
                await db.SaveChangesAsync();
            }
            return Results.Unauthorized();
        }

        session.IsCompleted = true;

        if (user.DisabledAt.HasValue)
            return Results.Json(new { Error = AuthConstants.ErrorAccountDisabled }, statusCode: 403);

        // A session from before an upgrade lacks one of these; the client asks for a new challenge
        if (session.DeviceChallengeKey is null || session.DeviceJson is null
            || JsonSerializer.Deserialize<DeviceDto>(session.DeviceJson) is not { } requested)
            return Results.Unauthorized();

        if (!DeviceProof.IsValid(session.DeviceChallengeKey, requested.DevicePublicKey, DeviceProof.Login, session.Id, request.DeviceProof))
            return await LoginHelper.RefuseUnprovenDeviceAsync(db, audit, httpContext, user);

        user.Role = AdminList.RoleFor(configuration, user.Email);

        user.LastLoginAt = DateTime.UtcNow;

        var device = await LoginHelper.MatchOrCreateDevice(db, user.Id, requested);
        device.LastSeenAt = DateTime.UtcNow;

        var roleStr = user.Role == UserRole.Admin ? Application.SharedConstants.AdminRole : null;
        var accessToken = tokenService.GenerateAccessToken(user.Id, user.Email, device.Id, roleStr);
        var (refreshToken, _) = await tokenService.GenerateRefreshTokenAsync(user.Id, device.Id);

        audit.LogEvent(AuditEvents.LoginSuccess, user.Id, device.Id,
            eventData: new { device.DeviceName },
            ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());

        LoginEnvelopes? envelopes = null;
        Guid? approvalRequestId = null;

        if (device.Status == DeviceStatus.Approved)
            envelopes = await LoginHelper.GetLoginEnvelopes(db, user.Id, device);
        else
            approvalRequestId = device.Id;

        await db.SaveChangesAsync();

        return Results.Ok(LoginHelper.BuildLoginResponse(
            httpContext, user.Id, device, accessToken, refreshToken, envelopes, approvalRequestId,
            roleStr, user.ForcePasswordReset));
    }

    /// <summary>
    /// KDF settings for an email with no account: the clients' defaults, and a salt that is the same every time it is
    /// asked for, as a real account's is.
    /// </summary>
    private static KdfConfigDto DecoyKdfConfig(IConfiguration configuration, string email)
    {
        var secret = Convert.FromBase64String(configuration["Jwt:Secret"]
            ?? throw new InvalidOperationException("JWT secret not configured."));
        var salt = HMACSHA256.HashData(secret, Encoding.UTF8.GetBytes($"login-decoy-salt:{email}"))[..16];
        return new KdfConfigDto("argon2id", 64, 3, 4, Convert.ToBase64String(salt));
    }
}
