using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Domain.Entities;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Server.Api.EndPoints;

public static class DeviceAuthHelper
{
    public static Guid GetUserId(ClaimsPrincipal user)
    {
        var sub = user.FindFirstValue(ClaimTypes.NameIdentifier)
                  ?? throw new UnauthorizedAccessException();
        return Guid.Parse(sub);
    }

    public static Guid GetDeviceId(ClaimsPrincipal user)
    {
        var deviceClaim = user.FindFirstValue(Application.SharedConstants.DeviceIdClaim)
                          ?? throw new UnauthorizedAccessException();
        return Guid.Parse(deviceClaim);
    }

    private static bool TryGetUserId(ClaimsPrincipal user, out Guid userId)
    {
        var sub = user.FindFirstValue(ClaimTypes.NameIdentifier);
        if (sub is not null && Guid.TryParse(sub, out userId))
            return true;
        userId = default;
        return false;
    }

    private static bool TryGetDeviceId(ClaimsPrincipal user, out Guid deviceId)
    {
        var deviceClaim = user.FindFirstValue(Application.SharedConstants.DeviceIdClaim);
        if (deviceClaim is not null && Guid.TryParse(deviceClaim, out deviceId))
            return true;
        deviceId = default;
        return false;
    }

    /// <summary>
    /// Reject the request if the caller's device isn't in
    /// <see cref="DeviceStatus.Approved"/>. Distinguishes:
    /// <list type="bullet">
    ///   <item>
    ///     <description>
    ///     <b>Device row missing for this user</b>: <b>401
    ///     Unauthorized</b>. The JWT references a device that doesn't
    ///     belong to the authenticated user (or doesn't exist at all)
    ///     — typically a stale cookie pointing at a deleted account
    ///     or a fresh DB. Returning 401 lets the SPA's refresh-and-
    ///     retry interceptor fail through to the login screen and
    ///     clear the dead cookie, instead of looping on opaque 403s
    ///     until the access token expires.
    ///     </description>
    ///   </item>
    ///   <item>
    ///     <description>
    ///     <b>Device row exists for this user but is not Approved</b>
    ///     (Pending, Rejected, Revoked): <b>403 Forbidden</b>. The
    ///     session is real; the device just hasn't been authorised
    ///     yet (or has been revoked). The client should surface
    ///     "approve me from another device" rather than
    ///     re-authenticating.
    ///     </description>
    ///   </item>
    /// </list>
    /// Returns <c>null</c> when the caller is fully authorised.
    /// <c>ApprovedDeviceFilter</c> runs this for every protected endpoint.
    /// The device-belongs-to-user binding is checked at the DB query
    /// so a JWT carrying someone else's device_id can't pass this
    /// gate.
    ///
    /// Note: claim presence and Guid-shape are enforced at JWT
    /// validation by <c>JwtBearerEvents.OnTokenValidated</c> in
    /// <c>AppBuilder.ConfigureAuthentication</c>, so any token
    /// reaching this helper has well-formed sub and device_id. The
    /// <c>TryGet*</c> calls below are defence-in-depth for direct
    /// non-JWT callers (e.g. unit tests).
    /// </summary>
    public static async Task<IResult?> RejectIfDeviceNotApproved(ClaimsPrincipal user, AppDbContext db)
    {
        if (!TryGetUserId(user, out var userId) || !TryGetDeviceId(user, out var deviceId))
            return Results.Unauthorized();

        // Only the status is read, so the row isn't tracked: this runs in a filter ahead of the endpoint, on the
        // same context, and a restore inserts that very device again.
        var status = await db.Devices
            .Where(d => d.Id == deviceId && d.UserId == userId)
            .Select(d => (DeviceStatus?)d.Status)
            .FirstOrDefaultAsync();
        if (status is null)
            return Results.Unauthorized();

        return status == DeviceStatus.Approved
            ? null
            : Results.Forbid();
    }
}
