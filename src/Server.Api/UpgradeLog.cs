using PsTotp.Server.Infrastructure.Data;
using Serilog;

namespace PsTotp.Server.Api;

public static class UpgradeLog
{
    /// <summary>Tells the operator what <see cref="DeviceKeyUpgrade"/> did. The audit log has the details.</summary>
    public static void DuplicateDevices(int revoked)
    {
        if (revoked > 0)
            Log.Information("Revoked {Count} duplicate device(s): the account has another one with the same key", revoked);
    }
}
