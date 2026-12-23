using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Application;
using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Application.DTOs;
using PsTotp.Server.Application.Services;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Server.Api.EndPoints;

/// <summary>
/// Step-up authentication: proof that the caller knows the account's password, presented as the
/// answer to a login challenge. Used by every endpoint that must not rely on a bearer token alone
/// (password change, recovery-code regeneration, recovery redemption).
/// </summary>
internal static class StepUpProof
{
    private const int MaxProofBase64Length = 128;

    /// <summary>
    /// Verifies <paramref name="proof"/> against <paramref name="user"/> and consumes its login session.
    /// </summary>
    /// <param name="email">The email the proof was made for.</param>
    /// <param name="user">
    /// The account with that email, or null when there is none. Such a proof fails and is throttled like a wrong one,
    /// so an anonymous caller can't tell the two apart.
    /// </param>
    /// <param name="category">Rate-limit bucket; a failed proof counts against it.</param>
    /// <param name="rateKey">Rate-limit key; defaults to the user's id.</param>
    /// <returns>null when the proof is good and the session is consumed; otherwise the response to return.</returns>
    /// <remarks>
    /// Failed proofs are throttled and audited like a failed login: otherwise a stolen access token
    /// would be an unlimited online password-guessing oracle that bypasses the login limiter. Call it
    /// before staging other changes, because a failure saves the audit entry. A failed proof also consumes its
    /// login session (the client must ask for a new challenge to try again).
    /// </remarks>
    public static async Task<IResult?> ConsumeAsync(
        AppDbContext db, IRateLimiter rateLimiter, IAuditService audit, HttpContext httpContext,
        string email, User? user, VerifierProof? proof,
        string category = SharedConstants.RateLimitStepUp, string? rateKey = null)
    {
        if (proof is null)
            return Results.BadRequest(new { Error = "Password proof is required" });

        var key = rateKey ?? user?.Id.ToString() ?? email;
        if (rateLimiter.IsRateLimited(key, category))
            return Results.StatusCode(429);

        // A login session is only good for the account it was issued for.
        var session = await db.LoginSessions.AsNoTracking().FirstOrDefaultAsync(s =>
            s.Id == proof.LoginSessionId && !s.IsCompleted && s.ExpiresAt > DateTime.UtcNow);
        if (session is null || session.Email != email)
            return Results.Unauthorized();

        if (user is null || !IsValid(user, session, proof.ClientProof))
        {
            // A failed proof burns its session: a client that retries the same request (Android's ApiClient
            // retries a 401 once after refreshing its token) is not counted twice, and one challenge can
            // never be used to try several guesses.
            await db.LoginSessions.Where(s => s.Id == session.Id).ExecuteUpdateAsync(s => s.SetProperty(x => x.IsCompleted, true));
            rateLimiter.RecordAttempt(key, category);
            if (user is not null)
            {
                audit.LogEvent(AuditEvents.LoginFailed, user.Id,
                    eventData: new { user.Email, StepUp = true },
                    ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());
            }
            await db.SaveChangesAsync();
            return Results.Unauthorized();
        }

        // Single use, even against two concurrent requests carrying the same proof: only one UPDATE
        // can flip the flag.
        var consumed = await db.LoginSessions
            .Where(s => s.Id == session.Id && !s.IsCompleted)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.IsCompleted, true));
        return consumed == 1 ? null : Results.Unauthorized();
    }

    /// <summary>Whether this is the user's proof for the session. A malformed one is just a wrong one.</summary>
    public static bool IsValid(User user, LoginSession session, string? clientProof)
    {
        // A proof is a 32-byte HMAC (44 base64 characters); do not size a buffer by whatever the client sent.
        var proofBytes = new byte[MaxProofBase64Length];
        return clientProof is { Length: > 0 and <= MaxProofBase64Length }
            && Convert.TryFromBase64String(clientProof, proofBytes, out var written)
            && PasswordVerifier.VerifyClientProof(user.PasswordVerifier, session.Nonce, session.Id, proofBytes[..written]);
    }
}
