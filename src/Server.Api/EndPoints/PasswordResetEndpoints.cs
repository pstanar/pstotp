using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Application.DTOs;
using PsTotp.Server.Application.Services;
using PsTotp.Server.Domain;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Server.Api.EndPoints;

public static class PasswordResetEndpoints
{
    private const int MaxResetSessionsPerEmail = 3;
    internal const int MaxFailedVerifyAttempts = 5;

    public static async Task<IResult> BeginPasswordReset(
        BeginPasswordResetRequest request,
        AppDbContext db,
        IEmailService emailService,
        IAuditService audit,
        IRateLimiter rateLimiter,
        IServer server,
        IConfiguration configuration,
        IHostEnvironment environment,
        HttpContext httpContext)
    {
        // IP-keyed rate limit — backstops the per-email session limit
        // below against an attacker rotating the email field. Real IP
        // comes through UseForwardedHeaders (App.cs:51).
        var clientIp = httpContext.Connection.RemoteIpAddress?.ToString();
        if (clientIp is not null)
        {
            if (rateLimiter.IsRateLimited(clientIp, Application.SharedConstants.RateLimitPasswordResetIp))
                return Results.StatusCode(429);
            rateLimiter.RecordAttempt(clientIp, Application.SharedConstants.RateLimitPasswordResetIp);
        }

        request = request with { Email = EmailAddress.Normalize(request.Email) };

        // Rate limit: max active sessions per email to prevent brute-force across sessions
        var recentCutoff = DateTime.UtcNow.AddMinutes(-15);
        var activeSessions = await db.PasswordResetSessions.CountAsync(s =>
            s.Email == request.Email && !s.IsCompleted && s.CreatedAt > recentCutoff);
        if (activeSessions >= MaxResetSessionsPerEmail)
            return Results.StatusCode(429);

        var code = RandomNumberGenerator.GetInt32(100000, 999999).ToString(CultureInfo.InvariantCulture);

        var session = new PasswordResetSession
        {
            Id = Guid.NewGuid(),
            Email = request.Email,
            VerificationCode = code,
            IsVerified = false,
            CreatedAt = DateTime.UtcNow,
            ExpiresAt = DateTime.UtcNow.AddMinutes(15),
        };

        // Match device if provided (for device envelope on verify)
        var user = await db.Users.FindByEmailAsync(request.Email);
        if (user != null && request.Device != null && !string.IsNullOrEmpty(request.Device.DevicePublicKey))
        {
            var device = await db.Devices.FirstOrDefaultAsync(d =>
                d.UserId == user.Id && d.DevicePublicKey == request.Device.DevicePublicKey
                && d.Status == DeviceStatus.Approved);
            session.DeviceId = device?.Id;
        }

        db.PasswordResetSessions.Add(session);

        if (user != null)
        {
            audit.LogEvent(AuditEvents.PasswordResetRequested, user.Id,
                ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());
        }

        await db.SaveChangesAsync();

        // Enumeration resistant: the response has the same shape whether or not the account exists. Without email
        // the code stays on the server (see --show-reset-code), except for a user of the server machine itself.
        string? returnCode = null;
        if (emailService.IsConfigured)
        {
            try
            {
                await emailService.SendVerificationCodeAsync(request.Email, code);
            }
            catch
            {
                return Results.StatusCode(502);
            }
        }
        else if (ResetCodeDelivery.IsLocalOnly(httpContext, server, configuration, environment.IsDevelopment()))
        {
            returnCode = code;
        }

        return Results.Ok(new BeginPasswordResetResponse(session.Id, emailService.IsConfigured, returnCode));
    }

    public static async Task<IResult> VerifyPasswordResetCode(
        VerifyPasswordResetCodeRequest request,
        AppDbContext db)
    {
        var session = await db.PasswordResetSessions.FirstOrDefaultAsync(s =>
            s.Id == request.ResetSessionId && !s.IsCompleted && s.ExpiresAt > DateTime.UtcNow);

        if (session is null)
            return Results.BadRequest(new { Error = "Invalid or expired reset session" });

        if (session.FailedVerifyAttempts >= MaxFailedVerifyAttempts)
            return Results.StatusCode(429);

        if (session.VerificationCode != request.VerificationCode)
        {
            session.FailedVerifyAttempts++;
            await db.SaveChangesAsync();
            return Results.BadRequest(new { Error = "Invalid verification code" });
        }

        session.IsVerified = true;
        await db.SaveChangesAsync();

        // Return KDF config and device envelope if available
        var user = await db.Users.FindByEmailAsync(session.Email);
        if (user is null)
            return Results.Ok(new VerifyPasswordResetCodeResponse(true, null, null));

        var kdfConfig = JsonSerializer.Deserialize<KdfConfigDto>(user.PasswordKdfConfig)!;

        EnvelopeDto? deviceEnvelope = null;
        if (session.DeviceId.HasValue)
        {
            var envelope = await db.VaultKeyEnvelopes.FirstOrDefaultAsync(e =>
                e.UserId == user.Id && e.DeviceId == session.DeviceId
                && e.EnvelopeType == EnvelopeType.Device && e.RevokedAt == null);
            if (envelope != null)
                deviceEnvelope = EnvelopeHelper.FromBytes(envelope.WrappedKeyPayload);
        }

        return Results.Ok(new VerifyPasswordResetCodeResponse(true, kdfConfig, deviceEnvelope));
    }

    public static async Task<IResult> CompletePasswordReset(
        CompletePasswordResetRequest request,
        AppDbContext db,
        ITokenService tokenService,
        IAuditService audit,
        HttpContext httpContext)
    {
        if (KdfGuard.Check(request.NewVerifier.Kdf) is { } badKdf)
            return badKdf;
        if (request.NewRecoveryEnvelope is not { } recoveryEnvelope)
            return Results.BadRequest(new { Error = "New recovery envelope is required" });
        if ((EnvelopeGuard.Check(request.NewPasswordEnvelope, "Password envelope")
            ?? EnvelopeGuard.Check(recoveryEnvelope, "Recovery envelope")
            ?? Base64Guard.Check(request.NewVerifier.Verifier, "Password verifier")) is { } badEnvelope)
            return badEnvelope;

        var session = await db.PasswordResetSessions.FirstOrDefaultAsync(s =>
            s.Id == request.ResetSessionId && s.IsVerified && !s.IsCompleted && s.ExpiresAt > DateTime.UtcNow);

        if (session is null)
            return Results.BadRequest(new { Error = "Invalid or expired reset session" });

        var user = await db.Users.FindByEmailAsync(session.Email);
        if (user is null)
            return Results.BadRequest(new { Error = "Account not found" });

        await using var transaction = await db.Database.BeginTransactionAsync();

        user.PasswordVerifier = Convert.FromBase64String(request.NewVerifier.Verifier);
        user.PasswordKdfConfig = JsonSerializer.Serialize(request.NewVerifier.Kdf);
        user.ForcePasswordReset = false;

        await EnvelopeHelper.ReplaceForNewPasswordAsync(db, user.Id, request.NewPasswordEnvelope, recoveryEnvelope);

        session.IsCompleted = true;

        await tokenService.RevokeAllUserTokensAsync(user.Id);

        Device? device = null;
        if (session.DeviceId.HasValue)
            device = await db.Devices.FirstOrDefaultAsync(d =>
                d.Id == session.DeviceId.Value && d.Status == DeviceStatus.Approved);

        device ??= await db.Devices.FirstOrDefaultAsync(d =>
            d.UserId == user.Id && d.Status == DeviceStatus.Approved);

        if (device is null)
            return Results.BadRequest(new { Error = "No approved device found" });

        var accessToken = tokenService.GenerateAccessToken(user.Id, user.Email, device.Id);
        var (refreshToken, _) = await tokenService.GenerateRefreshTokenAsync(user.Id, device.Id);

        audit.LogEvent(AuditEvents.PasswordResetCompleted, user.Id, device.Id,
            ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());

        await db.SaveChangesAsync();
        await transaction.CommitAsync();

        return Results.Ok(LoginHelper.BuildLoginResponse(
            httpContext, user.Id, device, accessToken, refreshToken, null, null));
    }
}
