using System.Data.Common;
using System.Net;
using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Application.Services;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Server.Api.EndPoints;

public static partial class SystemEndpoints
{
    private static CancellationTokenSource? _pendingShutdown;

    [LoggerMessage(Level = LogLevel.Warning, Message = "Not ready: {Count} database migration(s) waiting to be applied")]
    private static partial void LogMigrationsPending(ILogger logger, int count);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Not ready: the database could not be checked")]
    private static partial void LogDatabaseUnavailable(ILogger logger, Exception ex);

    /// <summary>
    /// Readiness: the database answers and no migration is waiting to be applied. It needs no sign-in,
    /// so the answer says nothing about why the server isn't ready. The log does.
    /// </summary>
    public static async Task<IResult> Ready(
        AppDbContext db, ILoggerFactory loggers, CancellationToken cancellationToken)
    {
        var logger = loggers.CreateLogger("PsTotp.Readiness");
        try
        {
            var pending = (await db.Database.GetPendingMigrationsAsync(cancellationToken)).Count();
            if (pending == 0)
                return Results.Ok(new { Status = "ready" });
            LogMigrationsPending(logger, pending);
        }
        // EF wraps failures it considers transient in InvalidOperationException.
        catch (Exception ex) when (ex is DbException or InvalidOperationException)
        {
            LogDatabaseUnavailable(logger, ex);
        }

        return Results.Json(new { Status = "unavailable" }, statusCode: StatusCodes.Status503ServiceUnavailable);
    }

    public static IResult GetSystemInfo(IConfiguration configuration)
    {
        return Results.Ok(new
        {
            ShutdownAvailable = configuration.GetValue<bool>("_Resolved:ShutdownEnabled"),
            MultiUser = configuration.GetValue<bool>("_Resolved:MultiUser"),
        });
    }

    public static async Task<IResult> Shutdown(
        ClaimsPrincipal principal,
        IHostApplicationLifetime lifetime,
        IConfiguration configuration,
        AppDbContext db,
        IAuditService audit,
        HttpContext httpContext)
    {
        if (!configuration.GetValue<bool>("_Resolved:ShutdownEnabled"))
            return Results.NotFound();

        var userId = DeviceAuthHelper.GetUserId(principal);
        var deviceId = DeviceAuthHelper.GetDeviceId(principal);

        audit.LogEvent(AuditEvents.SystemShutdown, userId, deviceId,
            ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());
        await db.SaveChangesAsync();

        // Delay shutdown so the HTTP response is sent first
        _ = Task.Run(async () =>
        {
            await Task.Delay(500);
            lifetime.StopApplication();
        });

        return Results.Ok(new { Message = "Shutdown initiated" });
    }

    /// <summary>
    /// Called by the browser via sendBeacon on pagehide. Starts a deferred shutdown
    /// that is cancelled if any subsequent request arrives (e.g. page refresh).
    /// It needs no sign-in, so only the app's own page on this machine may send it.
    /// </summary>
    public static IResult BrowserClosing(
        IHostApplicationLifetime lifetime, IConfiguration configuration, HttpContext httpContext)
    {
        if (!configuration.GetValue<bool>("_Resolved:ShutdownEnabled"))
            return Results.NotFound();

        if (!IsFromLocalPage(httpContext))
            return Results.StatusCode(StatusCodes.Status403Forbidden);

        CancelPendingShutdown();
        var cts = new CancellationTokenSource();
        Volatile.Write(ref _pendingShutdown, cts);

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(5), cts.Token);
                lifetime.StopApplication();
            }
            catch (OperationCanceledException) { }
        });

        return Results.Ok();
    }

    /// <summary>
    /// Whether the request is from a page this server served to a browser on this machine. The client address alone
    /// isn't enough: any website open in that browser can post here, and a reverse proxy on this machine that
    /// doesn't report its clients makes all of them look local.
    /// </summary>
    private static bool IsFromLocalPage(HttpContext httpContext)
    {
        var request = httpContext.Request;
        return httpContext.Connection.RemoteIpAddress is { } client && IPAddress.IsLoopback(client)
               && IsLoopbackName(request.Host.Host)
               && string.Equals(request.Headers.Origin, $"{request.Scheme}://{request.Host.Value}",
                   StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsLoopbackName(string host) =>
        string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
        || (IPAddress.TryParse(host, out var address) && IPAddress.IsLoopback(address));

    /// <summary>
    /// Cancels a pending deferred shutdown (called from middleware on every non-closing request).
    /// </summary>
    public static void CancelPendingShutdown()
    {
        var cts = Interlocked.Exchange(ref _pendingShutdown, null);
        if (cts == null) return;
        cts.Cancel();
        cts.Dispose();
    }
}
