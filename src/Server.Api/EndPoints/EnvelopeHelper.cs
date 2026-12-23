using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Application.DTOs;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Server.Api.EndPoints;

public static class EnvelopeHelper
{
    /// <summary>
    /// Replaces the envelopes that open with the password; the caller saves. They have to change together, or recovery
    /// would open nothing. They get the same date, because a recovery envelope older than the password one is reported
    /// as outdated (see <see cref="LoginHelper.GetLoginEnvelopes"/>).
    /// </summary>
    public static async Task ReplaceForNewPasswordAsync(
        AppDbContext db, Guid userId, EnvelopeDto passwordEnvelope, EnvelopeDto recoveryEnvelope)
    {
        var now = DateTime.UtcNow;
        await ReplaceAsync(db, userId, EnvelopeType.Password, passwordEnvelope, now);
        await ReplaceAsync(db, userId, EnvelopeType.Recovery, recoveryEnvelope, now);
    }

    /// <summary>Revokes the user's active envelope of <paramref name="type"/> and stages a new one; the caller saves.</summary>
    public static Task ReplaceAsync(AppDbContext db, Guid userId, EnvelopeType type, EnvelopeDto envelope) =>
        ReplaceAsync(db, userId, type, envelope, DateTime.UtcNow);

    private static async Task ReplaceAsync(
        AppDbContext db, Guid userId, EnvelopeType type, EnvelopeDto envelope, DateTime now)
    {
        var old = await db.VaultKeyEnvelopes.FirstOrDefaultAsync(e =>
            e.UserId == userId && e.EnvelopeType == type && e.RevokedAt == null);
        old?.RevokedAt = now;

        db.VaultKeyEnvelopes.Add(new VaultKeyEnvelope
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            EnvelopeType = type,
            WrappedKeyPayload = ToBytes(envelope),
            CreatedAt = now,
        });
    }

    public static byte[] ToBytes(EnvelopeDto envelope)
    {
        var ciphertext = Convert.FromBase64String(envelope.Ciphertext);
        var nonce = Convert.FromBase64String(envelope.Nonce);
        var result = new byte[nonce.Length + ciphertext.Length];
        nonce.CopyTo(result, 0);
        ciphertext.CopyTo(result, nonce.Length);
        return result;
    }

    public static EnvelopeDto FromBytes(byte[] payload)
    {
        const int nonceLen = 12;
        var nonce = Convert.ToBase64String(payload.AsSpan(0, nonceLen));
        var ciphertext = Convert.ToBase64String(payload.AsSpan(nonceLen));
        return new EnvelopeDto(ciphertext, nonce, 1);
    }
}
