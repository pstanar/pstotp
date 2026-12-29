using System.Diagnostics;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting.Systemd;
using Microsoft.Extensions.Hosting.WindowsServices;
using PsTotp.Server.Api;
using PsTotp.Server.Infrastructure.Data;
using Serilog;

#if DEBUG
Serilog.Debugging.SelfLog.Enable(Console.Error);
#endif

// --migrate: apply pending migrations and exit. Intended as the explicit
// step in a production deployment pipeline for non-SQLite providers, where
// automatic migration is off by default. Strip the flag before handing args
// to the generic host — it isn't a config key.
var migrateAndExit = args.Contains("--migrate");
var hostArgs = args.Where(a => a != "--migrate").ToArray();

// --show-reset-code EMAIL: print the active password-reset codes and exit.
var showResetCode = ShowResetCodeCommand.TryParse(hostArgs, out var resetEmail, out hostArgs);

// --rename-account ID NEW_EMAIL: give an account another email and exit.
var renameAccount = RenameAccountCommand.TryParse(hostArgs, out var renameId, out var renameEmail, out hostArgs);

try
{
    var builder = AppBuilder.CreateBuilder(hostArgs);

    var app = builder.Build();

    if (showResetCode)
    {
        using var scope = app.Services.CreateScope();
        try
        {
            return await ShowResetCodeCommand.RunAsync(
                scope.ServiceProvider.GetRequiredService<AppDbContext>(), resetEmail, Console.Out);
        }
        catch (Exception ex)
        {
            await Console.Error.WriteLineAsync($"Could not read the reset codes: {ex.Message}");
            return 1;
        }
    }

    if (renameAccount)
    {
        using var scope = app.Services.CreateScope();
        try
        {
            return await RenameAccountCommand.RunAsync(
                scope.ServiceProvider.GetRequiredService<AppDbContext>(), renameId, renameEmail, Console.Out);
        }
        catch (Exception ex)
        {
            await Console.Error.WriteLineAsync($"Could not rename the account: {ex.Message}");
            return 1;
        }
    }

    // Startup banner — sanitize connection string to avoid leaking credentials
    var dataDir = DataDirectory.Resolve(app.Configuration);
    var dbProvider = app.Configuration["_Resolved:DatabaseProvider"] ?? "unknown";
    var dbConn = app.Configuration["_Resolved:ConnectionString"] ?? "";
    // Shutdown via UI: auto-enabled for zero-config SQLite standalone, opt-in via EnableShutdown otherwise
    var isZeroConfigStandalone = !app.Environment.IsDevelopment()
                                 && app.Environment.EnvironmentName != "Testing"
                                 && !WindowsServiceHelpers.IsWindowsService()
                                 && !SystemdHelpers.IsSystemdService()
                                 && dbProvider == "SQLite";
    var shutdownEnabled = app.Configuration.GetValue("EnableShutdown", isZeroConfigStandalone);
    app.Configuration["_Resolved:ShutdownEnabled"] = shutdownEnabled.ToString();
    app.Configuration["_Resolved:MultiUser"] = (dbProvider != "SQLite").ToString();
    Log.Information("PsTotp starting{Mode}", migrateAndExit ? " in migration mode" : "");
    Log.Information("Data directory: {DataDir}", dataDir);
    Log.Information("Database: {Provider} ({Target})", dbProvider, SanitizeConnectionString(dbProvider, dbConn));

    if (migrateAndExit)
    {
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        try
        {
            var pending = (await db.Database.GetPendingMigrationsAsync()).ToList();
            if (pending.Count > 0)
                Log.Information("Applying {Count} pending migration(s): {Migrations}",
                    pending.Count, string.Join(", ", pending));
            UpgradeLog.DuplicateDevices(await DatabaseUpgrade.RunAsync(db));
            Log.Information(pending.Count > 0
                ? "Migrations applied successfully"
                : "No pending migrations — database is up to date");
            return 0;
        }
        catch (Exception ex) when (ex is not DuplicateEmailException)
        {
            Log.Error(ex, "Migration failed");
            return 1;
        }
    }

    App.Configure(app);
    Routes.MapRoutes(app);

    // Open browser in production SQLite mode
    if (!app.Environment.IsDevelopment()
        && app.Environment.EnvironmentName != "Testing"
        && !WindowsServiceHelpers.IsWindowsService()
        && !SystemdHelpers.IsSystemdService()
        && dbProvider == "SQLite"
        && app.Configuration.GetValue("OpenBrowser", true))
    {
        app.Lifetime.ApplicationStarted.Register(() =>
        {
            // Resolve the actual listening address. Prefer http over https
            // (no cert warning) but fall back to https when that's all
            // that's bound — e.g. a custom Kestrel cert with no plain-http
            // URL configured.
            var addresses = app.Urls;
            var url = addresses.FirstOrDefault(a => a.StartsWith("http://localhost", StringComparison.OrdinalIgnoreCase))
                      ?? addresses.FirstOrDefault(a => a.StartsWith("https://localhost", StringComparison.OrdinalIgnoreCase))
                      ?? addresses.FirstOrDefault(a => a.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
                         ?.Replace("0.0.0.0", "localhost")
                         .Replace("[::]", "localhost")
                      ?? addresses.FirstOrDefault(a => a.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                         ?.Replace("0.0.0.0", "localhost")
                         .Replace("[::]", "localhost")
                      ?? AuthConstants.DefaultProductionOrigin;

            Log.Information("Opening browser at {Url}", url);
            try
            {
                if (OperatingSystem.IsWindows())
                    Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
                else if (OperatingSystem.IsMacOS())
                    Process.Start("open", url);
                else
                    Process.Start("xdg-open", url);
            }
            catch
            {
                Log.Information("Open {Url} in your browser", url);
            }
        });
    }

    app.Run();
    return 0;
}
catch (DuplicateEmailException ex)
{
    // Something for the operator to resolve, not a crash. The log may go to a file only, so say it here as well.
    Log.Fatal("{Problem:l}", ex.Message);
    await Console.Error.WriteLineAsync(ex.Message);
    return 1;
}
finally
{
    Log.CloseAndFlush();
}

static string SanitizeConnectionString(string provider, string connectionString)
{
    if (provider == "SQLite")
        return connectionString; // SQLite is just a file path, no credentials

    // Extract host/database, strip credentials
    try
    {
        var parts = connectionString.Split(';')
            .Select(p => p.Trim())
            .Where(p => !string.IsNullOrEmpty(p))
            .Select(p =>
            {
                var key = p.Split('=')[0].Trim().ToLowerInvariant();
                return key is "password" or "pwd" or "user id" or "uid" or "username" ? null : p;
            })
            .Where(p => p != null);
        return string.Join("; ", parts);
    }
    catch
    {
        return "(connection configured)";
    }
}
