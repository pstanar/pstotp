using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Application.DTOs;
using PsTotp.Server.Application.Services;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Server.Api.EndPoints;

/// <summary>
/// Authenticated recovery management: regenerate codes, cancel sessions.
/// </summary>
public static class RecoveryManagementEndpoints
{
    public static async Task<IResult> RegenerateCodes(
        RecoveryCodeRegenerateRequest request,
        ClaimsPrincipal user,
        AppDbContext db,
        IAuditService audit,
        IRateLimiter rateLimiter,
        HttpContext httpContext)
    {
        var userId = DeviceAuthHelper.GetUserId(user);
        var (rejection, callerDevice) = await DeviceAuthHelper.AuthoriseCallerDevice(user, db);
        if (rejection is not null) return rejection;

        // A regeneration always brings new codes; the envelope-only rotation that follows a
        // password change travels in the password-change request instead.
        if (request.RotatedRecovery.RecoveryCodeHashes.Count == 0)
            return Results.BadRequest(new { Error = "Recovery code hashes are required" });
        if (EnvelopeGuard.Check(request.RotatedRecovery) is { } badEnvelope)
            return badEnvelope;

        // Step-up: the new recovery envelope is wrapped under a key derived from the password, so
        // the server must know the caller actually has it (a typo would give codes that can never
        // be redeemed, and a stolen access token must not be able to retire the real ones).
        var account = await db.Users.FirstOrDefaultAsync(u => u.Id == userId);
        if (account is null)
            return Results.Unauthorized();

        if (await StepUpProof.ConsumeAsync(db, rateLimiter, audit, httpContext, account, request.CurrentProof) is { } stepUpFailure)
            return stepUpFailure;

        var oldCodes = await db.RecoveryCodes
            .Where(c => c.UserId == userId && c.ReplacedAt == null)
            .ToListAsync();
        foreach (var code in oldCodes)
            code.ReplacedAt = DateTime.UtcNow;

        for (var i = 0; i < request.RotatedRecovery.RecoveryCodeHashes.Count; i++)
        {
            db.RecoveryCodes.Add(new RecoveryCode
            {
                Id = Guid.NewGuid(),
                UserId = userId,
                CodeHash = request.RotatedRecovery.RecoveryCodeHashes[i],
                CodeSlot = i,
                CreatedAt = DateTime.UtcNow,
            });
        }

        await EnvelopeHelper.ReplaceAsync(db, userId, EnvelopeType.Recovery, new EnvelopeDto(
            request.RotatedRecovery.RecoveryEnvelopeCiphertext,
            request.RotatedRecovery.RecoveryEnvelopeNonce,
            request.RotatedRecovery.RecoveryEnvelopeVersion));

        // Update recovery code salt on user (single SaveChangesAsync = single transaction)
        if (request.RotatedRecovery.RecoveryCodeSalt != null)
        {
            var userEntity = await db.Users.FindAsync(userId);
            if (userEntity != null)
                userEntity.RecoveryCodeSalt = request.RotatedRecovery.RecoveryCodeSalt;
        }

        audit.LogEvent(AuditEvents.RecoveryCodesRegenerated, userId, callerDevice!.Id,
            ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());

        await db.SaveChangesAsync();
        return Results.Ok(new RecoveryCodeRegenerateResponse(DateTime.UtcNow));
    }

    public static async Task<IResult> CancelRecovery(
        Guid sessionId,
        ClaimsPrincipal user,
        AppDbContext db,
        IAuditService audit,
        HttpContext httpContext)
    {
        var userId = DeviceAuthHelper.GetUserId(user);
        var (rejection, callerDevice) = await DeviceAuthHelper.AuthoriseCallerDevice(user, db);
        if (rejection is not null) return rejection;

        var session = await db.RecoverySessions.FirstOrDefaultAsync(s =>
            s.Id == sessionId && s.UserId == userId
            && (s.Status == RecoverySessionStatus.Pending || s.Status == RecoverySessionStatus.Ready));

        if (session is null)
            return Results.NotFound();

        session.Status = RecoverySessionStatus.Cancelled;
        session.CancelledAt = DateTime.UtcNow;

        audit.LogEvent(AuditEvents.RecoverySessionCancelled, userId, callerDevice!.Id,
            eventData: new { RecoverySessionId = session.Id },
            ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());

        await db.SaveChangesAsync();
        return Results.Ok();
    }
}
