using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Application.DTOs;
using PsTotp.Server.Application.Services;
using PsTotp.Server.Domain;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Server.Api.EndPoints;

/// <summary>
/// Public recovery flow: redeem code → get material → complete.
/// </summary>
public static class RecoveryFlowEndpoints
{
    private const int HoursToFinishRecovery = 48;

    public static async Task<IResult> RedeemCode(
        RecoveryRedeemRequest request,
        AppDbContext db,
        IConfiguration configuration,
        IRateLimiter rateLimiter,
        IAuditService audit,
        HttpContext httpContext)
    {
        request = request with { Email = EmailAddress.Normalize(request.Email) };
        if (rateLimiter.IsRateLimited(request.Email, Application.SharedConstants.RateLimitRecovery))
            return Results.StatusCode(429);

        var user = await db.Users.FindByEmailAsync(request.Email);

        // A wrong password proof is a guess too, but it is throttled per client and apart from the recovery-code
        // budget below (see RateLimitRecoveryProof): this endpoint is public, so a shared per-email budget
        // would let anyone who knows an email lock its owner out of recovery.
        var client = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        if (await StepUpProof.ConsumeAsync(db, rateLimiter, audit, httpContext, request.Email, user, request.VerifierProof,
                Application.SharedConstants.RateLimitRecoveryProof, $"{request.Email}|{client}") is { } stepUpFailure)
            return stepUpFailure;
        if (user is null)
            return Results.Unauthorized();

        // Said before the code is looked at: otherwise it is spent, and the user learns after the hold that the vault
        // can't be opened. On accounts without a separate code salt the right code wouldn't even match any more.
        if (await RefuseIfOutdatedAsync(db, audit, httpContext, user.Id) is { } outdated)
            return outdated;

        // Serializable transaction prevents concurrent creation of multiple active sessions
        await using var transaction = await db.Database.BeginTransactionAsync(System.Data.IsolationLevel.Serializable);

        var activeSession = await db.RecoverySessions.AsNoTracking().FirstOrDefaultAsync(s =>
            s.UserId == user.Id
            && (s.Status == RecoverySessionStatus.Pending || s.Status == RecoverySessionStatus.Ready)
            && s.ExpiresAt > DateTime.UtcNow);

        // Use dedicated recovery code salt if available, fall back to KDF salt for legacy accounts
        byte[] salt;
        if (!string.IsNullOrEmpty(user.RecoveryCodeSalt))
            salt = Convert.FromBase64String(user.RecoveryCodeSalt);
        else
        {
            var kdfConfig = System.Text.Json.JsonSerializer.Deserialize<KdfConfigDto>(user.PasswordKdfConfig)!;
            salt = Convert.FromBase64String(kdfConfig.Salt);
        }

        var codes = await db.RecoveryCodes.Where(c => c.UserId == user.Id && c.ReplacedAt == null).ToListAsync();
        var candidates = codes.Where(c => c.UsedAt == null).ToList();

        // The code that started the active recovery resumes it, for a client that lost the session ID. That is the
        // code used last, since there is one recovery at a time.
        var startingCode = activeSession is null ? null : codes.Where(c => c.UsedAt != null).MaxBy(c => c.UsedAt);
        if (startingCode is not null)
            candidates.Insert(0, startingCode);

        RecoveryCode? matchingCode = null;
        foreach (var code in candidates)
        {
            var expectedHash = Convert.FromBase64String(code.CodeHash);
            if (Argon2Kdf.VerifyRecoveryCode(request.RecoveryCode, salt, expectedHash))
            {
                matchingCode = code;
                break;
            }
        }

        if (matchingCode is null)
        {
            rateLimiter.RecordAttempt(request.Email, Application.SharedConstants.RateLimitRecovery);
            audit.LogEvent(AuditEvents.RecoveryCodeFailed, user.Id,
                ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());
            await db.SaveChangesAsync();
            await transaction.CommitAsync();
            return Results.BadRequest(new { Error = "Invalid recovery code" });
        }

        if (activeSession is not null)
        {
            // The password alone must not lead to the session: it opens the recovery envelope.
            if (matchingCode.UsedAt is null)
                return Results.Conflict(new
                {
                    Error = startingCode is not null
                        ? "A recovery is already in progress. To continue it, enter the recovery code it was started with."
                        : "A recovery is already in progress, but the recovery codes have been replaced since it started. "
                          + "Ask the administrator to cancel it, or wait until it expires.",
                });

            return await ResumeAsync(db, audit, httpContext, transaction, activeSession);
        }

        matchingCode.UsedAt = DateTime.UtcNow;

        var holdHours = configuration.GetValue("Recovery:HoldPeriodHours", 24);
        var releaseAt = DateTime.UtcNow.AddHours(holdHours);
        var recoverySession = new RecoverySession
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            Status = RecoverySessionStatus.Pending,
            RequiresWebAuthn = await db.WebAuthnCredentials.AnyAsync(c =>
                c.UserId == user.Id && c.RevokedAt == null),
            WebAuthnCompleted = false,
            CreatedAt = DateTime.UtcNow,
            ReleaseEarliestAt = releaseAt,
            // Counted from the release, so that a long hold can't use up the time there is to finish.
            ExpiresAt = releaseAt.AddHours(HoursToFinishRecovery),
        };

        db.RecoverySessions.Add(recoverySession);
        audit.LogEvent(AuditEvents.RecoveryCodeRedeemed, user.Id,
            eventData: new { RecoverySessionId = recoverySession.Id, matchingCode.CodeSlot },
            ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());
        await db.SaveChangesAsync();
        await transaction.CommitAsync();

        return Results.Ok(new RecoveryRedeemResponse(
            recoverySession.Id,
            recoverySession.RequiresWebAuthn,
            recoverySession.ReleaseEarliestAt));
    }

    /// <summary>Refuses a recovery that can't open the vault; null when it can go on.</summary>
    /// <param name="sessionId">The recovery being continued, or null when a code was entered.</param>
    private static async Task<IResult?> RefuseIfOutdatedAsync(
        AppDbContext db, IAuditService audit, HttpContext httpContext, Guid userId, Guid? sessionId = null)
    {
        if (!await EnvelopeHelper.IsRecoveryOutdatedAsync(db, userId))
            return null;

        audit.LogEvent(AuditEvents.RecoveryRefusedOutdated, userId,
            eventData: sessionId is null ? null : new { RecoverySessionId = sessionId },
            ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());
        await db.SaveChangesAsync();

        return Results.Conflict(new
        {
            Error = "Recovery codes can't open this vault, because the password was reset or changed after they were made. "
                    + (sessionId is null ? "This attempt used no code. " : "")
                    + "Sign in on a device or browser where you have used this account before, and regenerate the recovery "
                    + "codes in the settings.",
        });
    }

    /// <summary>
    /// Continues a recovery under a new session ID, with the same hold and expiry. The old ID stops working and the
    /// passkey is asked for again: otherwise someone who started the recovery with a stolen password and code would
    /// get the material once the owner resumes it and passes the passkey check.
    /// </summary>
    private static async Task<IResult> ResumeAsync(
        AppDbContext db, IAuditService audit, HttpContext httpContext, IDbContextTransaction transaction, RecoverySession active)
    {
        if (!await RecoveryManagementEndpoints.TryCancelAsync(db, active.UserId, active.Id))
            return Results.Conflict(new { Error = "The recovery has just ended. Please try again." });

        var resumed = new RecoverySession
        {
            Id = Guid.NewGuid(),
            UserId = active.UserId,
            Status = RecoverySessionStatus.Pending,
            RequiresWebAuthn = active.RequiresWebAuthn,
            WebAuthnCompleted = false,
            CreatedAt = active.CreatedAt,
            ReleaseEarliestAt = active.ReleaseEarliestAt,
            ExpiresAt = active.ExpiresAt,
        };
        db.RecoverySessions.Add(resumed);
        audit.LogEvent(AuditEvents.RecoverySessionResumed, active.UserId,
            eventData: new { RecoverySessionId = resumed.Id, PreviousSessionId = active.Id },
            ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());
        await db.SaveChangesAsync();
        await transaction.CommitAsync();

        return Results.Ok(new RecoveryRedeemResponse(resumed.Id, resumed.RequiresWebAuthn, resumed.ReleaseEarliestAt));
    }

    public static async Task<IResult> GetMaterial(
        Guid sessionId,
        RecoveryMaterialRequest request,
        AppDbContext db,
        IAuditService audit,
        HttpContext httpContext)
    {
        if (SignInGuard.CheckDevice(request.ReplacementDevice) is { } badDevice)
            return badDevice;

        var active = db.RecoverySessions.Where(s =>
            s.Id == sessionId
            && (s.Status == RecoverySessionStatus.Pending || s.Status == RecoverySessionStatus.Ready)
            && s.ExpiresAt > DateTime.UtcNow);
        var session = await active.AsNoTracking().FirstOrDefaultAsync();

        if (session is null)
            return Results.NotFound();

        // A recovery from before the check at the start, which would fail only after the hold. It can go on once the
        // envelope is renewed.
        if (await RefuseIfOutdatedAsync(db, audit, httpContext, session.UserId, session.Id) is { } outdated)
            return outdated;

        if (session.RequiresWebAuthn && !session.WebAuthnCompleted)
            return Results.Ok(new RecoveryMaterialResponse("webauthn_required", null, null, null));

        if (DateTime.UtcNow < session.ReleaseEarliestAt)
            return Results.Ok(new RecoveryMaterialResponse("pending", null, null, session.ReleaseEarliestAt));

        // Claim the session with an update that only an active one matches, so a cancellation that arrives at the same
        // time can't be overwritten. The row then stays locked until the commit.
        await using var transaction = await db.Database.BeginTransactionAsync();
        if (await active.ExecuteUpdateAsync(s => s.SetProperty(x => x.Status, RecoverySessionStatus.Ready)) == 0)
            return Results.NotFound();

        // Idempotent: reuse existing replacement device if already created (repeated polling)
        var (replacementDeviceId, challengeKey) = await db.RecoverySessions.Where(s => s.Id == sessionId)
            .Select(s => new ValueTuple<Guid?, byte[]?>(s.ReplacementDeviceId, s.DeviceChallengeKey)).FirstAsync();
        Device? replacementDevice;
        if (replacementDeviceId.HasValue)
        {
            replacementDevice = await db.Devices.FirstOrDefaultAsync(d => d.Id == replacementDeviceId.Value);
            // The owner turned the device down, which stops the recovery too.
            if (replacementDevice is null or { Status: DeviceStatus.Revoked })
                return Results.NotFound();
            // Entering the code again gives this device a session of its own (see ResumeAsync).
            if (DeviceKey.Hash(replacementDevice.DevicePublicKey) != DeviceKey.Hash(request.ReplacementDevice.DevicePublicKey))
                return Results.Conflict(new { Error = "Enter the recovery code again to continue on this device." });
        }
        else
        {
            // A new one stays pending until Complete, so an abandoned or cancelled recovery leaves no approved device.
            replacementDevice = await LoginHelper.FindActiveDeviceAsync(
                db, session.UserId, request.ReplacementDevice.DevicePublicKey);
            if (replacementDevice is null)
            {
                replacementDevice = LoginHelper.NewPendingDevice(session.UserId, request.ReplacementDevice);
                db.Devices.Add(replacementDevice);
            }
            var newDeviceId = replacementDevice.Id;
            await db.RecoverySessions.Where(s => s.Id == sessionId)
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.ReplacementDeviceId, newDeviceId));
        }

        if (challengeKey is null)
        {
            challengeKey = DeviceProof.NewKey();
            await db.RecoverySessions.Where(s => s.Id == sessionId)
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.DeviceChallengeKey, challengeKey));
        }

        var recoveryEnvelope = await db.VaultKeyEnvelopes.FirstOrDefaultAsync(e =>
            e.UserId == session.UserId && e.EnvelopeType == EnvelopeType.Recovery && e.RevokedAt == null);

        audit.LogEvent(AuditEvents.RecoveryMaterialReleased, session.UserId, replacementDevice.Id,
            eventData: new { RecoverySessionId = session.Id },
            ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());

        try
        {
            await db.SaveChangesAsync();
        }
        catch (DbUpdateException)
        {
            // The device may have signed in at the same time, and has a row of its own now.
            await transaction.RollbackAsync();
            db.ChangeTracker.Clear();
            if (await LoginHelper.FindActiveDeviceAsync(db, session.UserId, request.ReplacementDevice.DevicePublicKey) is null)
                throw;
            return Results.Conflict(new { Error = "The recovery changed in the meantime. Please try again." });
        }
        await transaction.CommitAsync();

        EnvelopeDto? envelopeDto = recoveryEnvelope != null
            ? EnvelopeHelper.FromBytes(recoveryEnvelope.WrappedKeyPayload) : null;

        return Results.Ok(new RecoveryMaterialResponse("ready", envelopeDto, replacementDevice.Id, null, DeviceProof.Challenge(challengeKey)));
    }

    public static async Task<IResult> Complete(
        Guid sessionId,
        RecoveryCompleteRequest request,
        AppDbContext db,
        ITokenService tokenService,
        IAuditService audit,
        HttpContext httpContext)
    {
        if ((EnvelopeGuard.Check(request.RotatedRecovery)
            ?? EnvelopeGuard.CheckEncodingOnly(request.DeviceEnvelope, "Device envelope")) is { } badEnvelope)
            return badEnvelope;
        if (request.DeviceProof is null)
            return Results.BadRequest(new { Error = "Update the app to finish the recovery." });

        // Completes at most once, and not after a cancellation or the expiry (see GetMaterial). Returning before the
        // commit undoes it.
        await using var transaction = await db.Database.BeginTransactionAsync();
        var claimed = await db.RecoverySessions
            .Where(s => s.Id == sessionId && s.Status == RecoverySessionStatus.Ready && s.ExpiresAt > DateTime.UtcNow)
            .ExecuteUpdateAsync(s => s
                .SetProperty(x => x.Status, RecoverySessionStatus.Completed)
                .SetProperty(x => x.CompletedAt, DateTime.UtcNow));
        if (claimed == 0)
            return Results.NotFound();
        var session = await db.RecoverySessions.AsNoTracking().FirstAsync(s => s.Id == sessionId);

        // Use server-stored device ID, not client-supplied value
        var replacementDeviceId = session.ReplacementDeviceId
            ?? throw new InvalidOperationException("Recovery session has no replacement device");

        var device = await db.Devices.FirstOrDefaultAsync(d => d.Id == replacementDeviceId);
        if (device is null or { Status: DeviceStatus.Revoked })
            return Results.NotFound();
        if (!DeviceProof.IsValid(session.DeviceChallengeKey, device.DevicePublicKey, DeviceProof.Recovery, session.Id, request.DeviceProof))
            return Results.Json(new { Error = AuthConstants.ErrorDeviceNotProven }, statusCode: 403);

        device.Status = DeviceStatus.Approved;
        device.ApprovedAt ??= DateTime.UtcNow;

        // There is one already if the owner approved the device from another one in the meantime.
        await db.VaultKeyEnvelopes
            .Where(e => e.DeviceId == replacementDeviceId && e.EnvelopeType == EnvelopeType.Device && e.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(e => e.RevokedAt, DateTime.UtcNow));

        db.VaultKeyEnvelopes.Add(new VaultKeyEnvelope
        {
            Id = Guid.NewGuid(),
            UserId = session.UserId,
            DeviceId = replacementDeviceId,
            EnvelopeType = EnvelopeType.Device,
            WrappedKeyPayload = EnvelopeHelper.ToBytes(request.DeviceEnvelope),
            CreatedAt = DateTime.UtcNow,
        });

        var oldCodes = await db.RecoveryCodes
            .Where(c => c.UserId == session.UserId && c.ReplacedAt == null)
            .ToListAsync();
        foreach (var code in oldCodes)
            code.ReplacedAt = DateTime.UtcNow;

        for (var i = 0; i < request.RotatedRecovery.RecoveryCodeHashes.Count; i++)
        {
            db.RecoveryCodes.Add(new RecoveryCode
            {
                Id = Guid.NewGuid(),
                UserId = session.UserId,
                CodeHash = request.RotatedRecovery.RecoveryCodeHashes[i],
                CodeSlot = i,
                CreatedAt = DateTime.UtcNow,
            });
        }

        // Update the recovery code salt
        if (request.RotatedRecovery.RecoveryCodeSalt != null)
        {
            var recoveryUser = await db.Users.FindAsync(session.UserId);
            if (recoveryUser != null)
                recoveryUser.RecoveryCodeSalt = request.RotatedRecovery.RecoveryCodeSalt;
        }

        await EnvelopeHelper.ReplaceAsync(db, session.UserId, EnvelopeType.Recovery, new EnvelopeDto(
            request.RotatedRecovery.RecoveryEnvelopeCiphertext,
            request.RotatedRecovery.RecoveryEnvelopeNonce,
            request.RotatedRecovery.RecoveryEnvelopeVersion));

        audit.LogEvent(AuditEvents.RecoveryCompleted, session.UserId, replacementDeviceId,
            eventData: new { RecoverySessionId = session.Id },
            ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());

        // Issue auth tokens within the same transaction so recovery + tokens are atomic
        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == session.UserId);

        string? accessToken = null;
        string? refreshToken = null;
        if (user != null)
        {
            accessToken = tokenService.GenerateAccessToken(user.Id, user.Email, device.Id);
            (refreshToken, _) = await tokenService.GenerateRefreshTokenAsync(user.Id, device.Id);
        }

        await db.SaveChangesAsync();
        await transaction.CommitAsync();

        // Set cookies after commit so a rollback doesn't leave invalid cookies
        if (user is not null && accessToken is not null)
        {
            var isWeb = LoginHelper.IsWebClient(device.ClientType);
            if (isWeb)
                LoginHelper.SetTokenCookies(httpContext, accessToken, refreshToken!);

            // The password survives a recovery, and so does a forced reset of it.
            return Results.Ok(new
            {
                userId = session.UserId,
                accessToken = isWeb ? null : accessToken,
                refreshToken = isWeb ? null : refreshToken,
                forcePasswordReset = user.ForcePasswordReset,
            });
        }

        return Results.Ok(new { userId = session.UserId, accessToken = (string?)null, refreshToken = (string?)null, forcePasswordReset = false });
    }
}
