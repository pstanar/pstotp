using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Application.DTOs;
using PsTotp.Server.Application.Services;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Server.Api.EndPoints;

public static class AccountEndpoints
{
    public static async Task<IResult> ChangePassword(
        PasswordChangeRequest request,
        ClaimsPrincipal principal,
        AppDbContext db,
        ITokenService tokenService,
        IAuditService audit,
        IRateLimiter rateLimiter,
        HttpContext httpContext)
    {
        var userId = DeviceAuthHelper.GetUserId(principal);
        var deviceId = DeviceAuthHelper.GetDeviceId(principal);

        // Verify caller's device is approved
        var callerDevice = await db.Devices.FirstOrDefaultAsync(d =>
            d.Id == deviceId && d.UserId == userId && d.Status == DeviceStatus.Approved);
        if (callerDevice is null)
            return Results.Forbid();

        if (KdfGuard.Check(request.NewVerifier.Kdf) is { } badKdf)
            return badKdf;

        if (request.NewRecoveryEnvelope is not { } recoveryEnvelope)
            return Results.BadRequest(new { Error = "New recovery envelope is required" });
        if ((EnvelopeGuard.Check(request.NewPasswordEnvelope, "Password envelope")
            ?? EnvelopeGuard.Check(recoveryEnvelope, "Recovery envelope")) is { } badEnvelope)
            return badEnvelope;

        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == userId);
        if (user is null)
            return Results.Unauthorized();

        // Step-up: verify the current password via a login-session proof
        if (await StepUpProof.ConsumeAsync(db, rateLimiter, audit, httpContext, user, request.CurrentProof) is { } stepUpFailure)
            return stepUpFailure;

        await using var transaction = await db.Database.BeginTransactionAsync();

        user.PasswordVerifier = Convert.FromBase64String(request.NewVerifier.Verifier);
        user.PasswordKdfConfig = System.Text.Json.JsonSerializer.Serialize(request.NewVerifier.Kdf);
        user.UpdatedAt = DateTime.UtcNow;

        await EnvelopeHelper.ReplaceAsync(db, userId, EnvelopeType.Password, request.NewPasswordEnvelope);

        // The recovery envelope is wrapped under a key derived from the password, so it has to move
        // with it, in the same transaction; otherwise recovery would open nothing after a change.
        await EnvelopeHelper.ReplaceAsync(db, userId, EnvelopeType.Recovery, recoveryEnvelope);

        audit.LogEvent(AuditEvents.PasswordChanged, userId, deviceId,
            ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());

        await tokenService.RevokeAllUserTokensAsync(userId);

        var email = principal.FindFirstValue(ClaimTypes.Email) ?? user.Email;
        var accessToken = tokenService.GenerateAccessToken(userId, email, deviceId);
        var (refreshToken, _) = await tokenService.GenerateRefreshTokenAsync(userId, deviceId);

        // Single save: password change + revocation + new token + audit
        await db.SaveChangesAsync();
        await transaction.CommitAsync();

        var isWeb = LoginHelper.IsWebClient(callerDevice.ClientType);
        if (isWeb)
            LoginHelper.SetTokenCookies(httpContext, accessToken, refreshToken);

        return Results.Ok(new PasswordChangeResponse(
            isWeb ? null : accessToken,
            isWeb ? null : refreshToken));
    }

    public static async Task<IResult> LogVaultExported(
        ClaimsPrincipal principal,
        AppDbContext db,
        IAuditService audit,
        HttpContext httpContext)
    {
        var userId = DeviceAuthHelper.GetUserId(principal);
        var deviceId = DeviceAuthHelper.GetDeviceId(principal);
        audit.LogEvent(AuditEvents.VaultExported, userId, deviceId,
            ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());
        await db.SaveChangesAsync();
        return Results.Ok();
    }

    public static async Task<IResult> LogVaultImported(
        ClaimsPrincipal principal,
        AppDbContext db,
        IAuditService audit,
        HttpContext httpContext)
    {
        var userId = DeviceAuthHelper.GetUserId(principal);
        var deviceId = DeviceAuthHelper.GetDeviceId(principal);
        audit.LogEvent(AuditEvents.VaultImported, userId, deviceId,
            ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());
        await db.SaveChangesAsync();
        return Results.Ok();
    }
}
