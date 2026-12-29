using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Application.DTOs;
using PsTotp.Server.Application.Services;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Server.Api.EndPoints;

/// <summary>
/// Shared login orchestration: device matching, envelope retrieval, cookie setting, response building.
/// Used by both password login (AuthEndpoints) and passkey login (WebAuthnAssertionEndpoints).
/// </summary>
public static class LoginHelper
{
    public static bool IsWebClient(string? clientType) =>
        string.Equals(clientType, AuthConstants.WebClientType, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Answers a sign-in whose password or passkey was right but whose device proof wasn't. It also saves the caller's
    /// changes, which use up the challenge.
    /// </summary>
    public static async Task<IResult> RefuseUnprovenDeviceAsync(AppDbContext db, IAuditService audit, HttpContext httpContext, User user)
    {
        audit.LogEvent(AuditEvents.LoginFailed, user.Id,
            eventData: new { user.Email, Reason = "device_proof" },
            ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());
        await db.SaveChangesAsync();
        return Results.Json(new { Error = AuthConstants.ErrorDeviceNotProven }, statusCode: 403);
    }

    /// <summary>The account's device with this public key, unless it was revoked.</summary>
    public static async Task<Device?> FindActiveDeviceAsync(AppDbContext db, Guid userId, string? devicePublicKey) =>
        DeviceKey.Hash(devicePublicKey) is { } hash
            ? await db.Devices.FirstOrDefaultAsync(d => d.UserId == userId && d.ActiveKeyHash == hash)
            : null;

    public static Device NewPendingDevice(Guid userId, DeviceDto deviceDto) => new()
    {
        Id = Guid.NewGuid(),
        UserId = userId,
        DeviceName = deviceDto.DeviceName,
        Platform = deviceDto.Platform,
        ClientType = deviceDto.ClientType,
        DevicePublicKey = deviceDto.DevicePublicKey,
        ActiveKeyHash = DeviceKey.Hash(deviceDto.DevicePublicKey),
        Status = DeviceStatus.Pending,
        CreatedAt = DateTime.UtcNow,
    };

    /// <summary>
    /// Matches an existing device by its public key, or saves a new pending one, along with the caller's other changes.
    /// Call it outside a transaction: on PostgreSQL the failed insert would end the caller's.
    /// </summary>
    public static async Task<Device> MatchOrCreateDevice(
        AppDbContext db, Guid userId, DeviceDto deviceDto)
    {
        var device = await FindActiveDeviceAsync(db, userId, deviceDto.DevicePublicKey);
        if (device is null)
        {
            device = NewPendingDevice(userId, deviceDto);
            db.Devices.Add(device);
            try
            {
                await db.SaveChangesAsync();
                return device;
            }
            catch (DbUpdateException)
            {
                // Another request may have added the same device at the same time.
                db.Entry(device).State = EntityState.Detached;
                device = await FindActiveDeviceAsync(db, userId, deviceDto.DevicePublicKey);
                if (device is null) throw;
            }
        }

        device.DeviceName = deviceDto.DeviceName;
        return device;
    }

    /// <summary>
    /// Fetch password and device envelopes for an approved device.
    /// </summary>
    public static async Task<LoginEnvelopes> GetLoginEnvelopes(
        AppDbContext db, Guid userId, Device device)
    {
        var passwordEnvelope = await db.VaultKeyEnvelopes.FirstOrDefaultAsync(e =>
            e.UserId == userId && e.EnvelopeType == EnvelopeType.Password && e.RevokedAt == null);

        VaultKeyEnvelope? deviceEnvelope = null;
        if (!string.IsNullOrEmpty(device.DevicePublicKey))
        {
            deviceEnvelope = await db.VaultKeyEnvelopes.FirstOrDefaultAsync(e =>
                e.UserId == userId && e.DeviceId == device.Id
                && e.EnvelopeType == EnvelopeType.Device && e.RevokedAt == null);
        }

        return new LoginEnvelopes(
            passwordEnvelope != null ? EnvelopeHelper.FromBytes(passwordEnvelope.WrappedKeyPayload) : null,
            deviceEnvelope != null ? EnvelopeHelper.FromBytes(deviceEnvelope.WrappedKeyPayload) : null,
            await EnvelopeHelper.IsRecoveryOutdatedAsync(db, userId));
    }

    /// <summary>
    /// Set httpOnly token cookies for web clients.
    /// </summary>
    public static void SetTokenCookies(HttpContext httpContext, string accessToken, string refreshToken)
    {
        httpContext.Response.Cookies.Append(AuthConstants.AccessTokenCookieName, accessToken, new CookieOptions
        {
            HttpOnly = true, Secure = true, SameSite = SameSiteMode.Strict,
            Path = "/", MaxAge = TimeSpan.FromMinutes(15),
        });
        httpContext.Response.Cookies.Append(AuthConstants.RefreshTokenCookieName, refreshToken, new CookieOptions
        {
            HttpOnly = true, Secure = true, SameSite = SameSiteMode.Strict,
            Path = AuthConstants.RefreshTokenCookiePath, MaxAge = TimeSpan.FromDays(30),
        });
    }

    /// <summary>
    /// Clear token cookies on logout.
    /// </summary>
    public static void ClearTokenCookies(HttpContext httpContext)
    {
        // __Host- cookies require Secure on every Set-Cookie, including deletion
        httpContext.Response.Cookies.Delete(AuthConstants.AccessTokenCookieName, new CookieOptions
        {
            Path = "/", Secure = true, HttpOnly = true, SameSite = SameSiteMode.Strict,
        });
        httpContext.Response.Cookies.Delete(AuthConstants.RefreshTokenCookieName, new CookieOptions
        {
            Path = AuthConstants.RefreshTokenCookiePath, Secure = true, HttpOnly = true, SameSite = SameSiteMode.Strict,
        });
    }

    /// <summary>
    /// Build the standard login response, setting cookies for web clients.
    /// </summary>
    public static LoginCompleteResponse BuildLoginResponse(
        HttpContext httpContext, Guid userId, Device device,
        string accessToken, string refreshToken,
        LoginEnvelopes? envelopes, Guid? approvalRequestId,
        string? role = null, bool forcePasswordReset = false)
    {
        var isWeb = IsWebClient(device.ClientType);
        if (isWeb)
            SetTokenCookies(httpContext, accessToken, refreshToken);

        return new LoginCompleteResponse(
            userId,
            isWeb ? null : accessToken,
            isWeb ? null : refreshToken,
            new LoginDeviceInfo(device.Id, device.Status.ToString().ToLowerInvariant(), device.Status == DeviceStatus.Approved),
            envelopes,
            approvalRequestId,
            role,
            forcePasswordReset);
    }
}
