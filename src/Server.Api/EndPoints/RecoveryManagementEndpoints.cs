using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Application.DTOs;
using PsTotp.Server.Application.Services;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;
using PsTotp.Server.Infrastructure.Services;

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
        var callerDeviceId = DeviceAuthHelper.GetDeviceId(user);

        // A regeneration always brings new codes; the envelope-only rotation that follows a
        // password change travels in the password-change request instead.
        if (request.RotatedRecovery?.RecoveryCodeHashes is not { Count: > 0 })
            return Results.BadRequest(new { Error = "Recovery code hashes are required" });
        if (EnvelopeGuard.Check(request.RotatedRecovery) is { } badEnvelope)
            return badEnvelope;

        // Step-up: the new recovery envelope is wrapped under a key derived from the password, so
        // the server must know the caller actually has it (a typo would give codes that can never
        // be redeemed, and a stolen access token must not be able to retire the real ones).
        var account = await db.Users.FirstOrDefaultAsync(u => u.Id == userId);
        if (account is null)
            return Results.Unauthorized();

        if (await StepUpProof.ConsumeAsync(db, rateLimiter, audit, httpContext, account.Email, account, request.CurrentProof) is { } stepUpFailure)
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

        audit.LogEvent(AuditEvents.RecoveryCodesRegenerated, userId, callerDeviceId,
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
        var callerDeviceId = DeviceAuthHelper.GetDeviceId(user);

        await using var transaction = await db.Database.BeginTransactionAsync();
        if (!await TryCancelAsync(db, userId, sessionId))
            return Results.NotFound();

        audit.LogEvent(AuditEvents.RecoverySessionCancelled, userId, callerDeviceId,
            eventData: new { RecoverySessionId = sessionId },
            ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());

        await db.SaveChangesAsync();
        await transaction.CommitAsync();
        return Results.Ok();
    }

    /// <summary>
    /// Cancels a recovery that is still running, along with the device it was setting up. Call it in a transaction.
    /// </summary>
    /// <returns>False when there is no such recovery.</returns>
    internal static async Task<bool> TryCancelAsync(AppDbContext db, Guid userId, Guid sessionId)
    {
        var cancelled = await db.RecoverySessions
            .Where(s => s.Id == sessionId && s.UserId == userId
                && (s.Status == RecoverySessionStatus.Pending || s.Status == RecoverySessionStatus.Ready))
            .ExecuteUpdateAsync(s => s
                .SetProperty(x => x.Status, RecoverySessionStatus.Cancelled)
                .SetProperty(x => x.CancelledAt, DateTime.UtcNow));
        if (cancelled == 0)
            return false;

        await RecoveryDevices.RevokeUnfinishedAsync(db, db.RecoverySessions
            .Where(s => s.Id == sessionId && s.ReplacementDeviceId != null)
            .Select(s => s.ReplacementDeviceId!.Value));
        return true;
    }

    /// <summary>
    /// Cancels the recoveries that are setting up a device the owner turned down; left running, they would block a
    /// new one until they expire. Call it in a transaction, and save afterwards.
    /// </summary>
    internal static async Task CancelForDeviceAsync(
        AppDbContext db, IAuditService audit, HttpContext httpContext, Guid userId, Guid deviceId, Guid callerDeviceId)
    {
        var sessionIds = await db.RecoverySessions
            .Where(s => s.UserId == userId && s.ReplacementDeviceId == deviceId)
            .Select(s => s.Id)
            .ToListAsync();
        foreach (var sessionId in sessionIds)
        {
            if (!await TryCancelAsync(db, userId, sessionId))
                continue;
            audit.LogEvent(AuditEvents.RecoverySessionCancelled, userId, callerDeviceId,
                eventData: new { RecoverySessionId = sessionId },
                ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());
        }
    }
}
