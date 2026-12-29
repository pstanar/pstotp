using System.Data;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Application.DTOs;
using PsTotp.Server.Application.Services;
using PsTotp.Server.Domain;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Server.Api.EndPoints;

public static class BackupEndpoints
{
    /// <summary>The largest restore upload; the default is 30 MB. The export refuses to write a larger backup.</summary>
    public const long MaxRestoreBytes = 500_000_000;

    /// <summary>Room in an upload for what surrounds the payload: the other header fields and the form itself.</summary>
    private const int UploadOverheadBytes = 1_000;

    private const int PayloadChunkBytes = 3 * 1024 * 1024;

    private const string BackupFormat = "pstotp-admin-backup";

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false,
        Converters = { new UtcDateTimeConverter() },
    };

    /// <summary>
    /// Backups made before the database reads marked their dates as UTC hold some without a zone, and PostgreSQL
    /// accepts no others.
    /// </summary>
    private sealed class UtcDateTimeConverter : JsonConverter<DateTime>
    {
        public override DateTime Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            Infrastructure.Data.UtcDateTimeConverter.AsUtc(reader.GetDateTime());

        public override void Write(Utf8JsonWriter writer, DateTime value, JsonSerializerOptions options) =>
            writer.WriteStringValue(Infrastructure.Data.UtcDateTimeConverter.AsUtc(value));
    }

    public static async Task<IResult> ExportBackup(
        BackupRequest request,
        ClaimsPrincipal principal,
        AppDbContext db,
        IAuditService audit,
        HttpContext httpContext)
    {
        var adminId = DeviceAuthHelper.GetUserId(principal);

        var data = await ReadAllAsync(db);

        // Serialize → encrypt
        var json = JsonSerializer.SerializeToUtf8Bytes(data, JsonOpts);
        var salt = Argon2Kdf.GenerateSalt();
        var key = Argon2Kdf.DeriveKey(Encoding.UTF8.GetBytes(request.Password), salt, KdfConfig.Default);
        var encrypted = AesGcmHelper.Encrypt(key, json);

        if (!FitsRestore(encrypted.Length))
            return Results.BadRequest(new { Error = "The data is too large for a backup that could be restored. Back up the database itself instead." });

        audit.LogEvent(AuditEvents.BackupExported, adminId,
            eventData: new { UserCount = data.Users.Count, EntryCount = data.VaultEntries.Count },
            ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());
        await db.SaveChangesAsync();

        var exportedAt = DateTime.UtcNow;
        return Results.Stream(stream => WriteBackupAsync(stream, exportedAt, salt, encrypted),
            "application/json", $"pstotp-backup-{exportedAt:yyyy-MM-dd}.json");
    }

    /// <summary>Whether a backup with a payload of this many bytes can be uploaded again.</summary>
    public static bool FitsRestore(long payloadBytes) =>
        (payloadBytes + 2) / 3 * 4 <= MaxRestoreBytes - UploadOverheadBytes;

    /// <summary>
    /// Writes a <see cref="BackupFileHeader"/>, the payload in pieces: the JSON writer refuses one value over
    /// about 125 MB.
    /// </summary>
    private static async Task WriteBackupAsync(Stream stream, DateTime exportedAt, byte[] salt, byte[] payload)
    {
        await using var writer = new Utf8JsonWriter(stream);
        writer.WriteStartObject();
        writer.WriteNumber("version", 1);
        writer.WriteString("format", BackupFormat);
        writer.WriteString("exportedAt", exportedAt);
        writer.WriteBase64String("salt", salt);
        writer.WritePropertyName("payload");
        for (var offset = 0; offset < payload.Length; offset += PayloadChunkBytes)
        {
            var length = Math.Min(PayloadChunkBytes, payload.Length - offset);
            writer.WriteBase64StringSegment(payload.AsSpan(offset, length), offset + length == payload.Length);
            await writer.FlushAsync();
        }
        writer.WriteEndObject();
    }

    /// <summary>
    /// Reads all persistent data as of one moment. Without that, a change made between two of the queries can leave a row
    /// without its parent, which can't be restored, or a password that doesn't match its key envelope.
    /// </summary>
    private static async Task<BackupData> ReadAllAsync(AppDbContext db)
    {
        // Repeatable read is a snapshot on PostgreSQL and MySQL, and SQLite makes writers wait. SQL Server's still lets
        // new rows appear, so it needs serializable: writers wait there too.
        var isolation = db.Database.IsSqlServer() ? IsolationLevel.Serializable : IsolationLevel.RepeatableRead;
        await using var transaction = await db.Database.BeginTransactionAsync(isolation);

        var data = new BackupData(
            Users: await db.Users.AsNoTracking().Select(u => new BackupUser(
                u.Id, u.Email, Convert.ToBase64String(u.PasswordVerifier), u.PasswordKdfConfig,
                u.Role.ToString(), u.DisabledAt, u.ForcePasswordReset,
                u.CreatedAt, u.UpdatedAt, u.LastLoginAt,
                u.RecoveryCodeSalt
            )).ToListAsync(),
            Devices: await db.Devices.AsNoTracking().Select(d => new BackupDevice(
                d.Id, d.UserId, d.DeviceName, d.Platform, d.ClientType,
                d.Status.ToString(), d.DevicePublicKey,
                d.CreatedAt, d.ApprovedAt, d.LastSeenAt, d.RevokedAt
            )).ToListAsync(),
            VaultEntries: await db.VaultEntries.AsNoTracking().Select(e => new BackupVaultEntry(
                e.Id, e.UserId, Convert.ToBase64String(e.EntryPayload), e.EntryVersion, e.SortOrder,
                e.CreatedAt, e.UpdatedAt, e.DeletedAt
            )).ToListAsync(),
            VaultKeyEnvelopes: await db.VaultKeyEnvelopes.AsNoTracking().Select(e => new BackupVaultKeyEnvelope(
                e.Id, e.UserId, e.DeviceId, e.EnvelopeType.ToString(),
                Convert.ToBase64String(e.WrappedKeyPayload), e.CreatedAt, e.RevokedAt
            )).ToListAsync(),
            RecoveryCodes: await db.RecoveryCodes.AsNoTracking().Select(c => new BackupRecoveryCode(
                c.Id, c.UserId, c.CodeHash, c.CodeSlot,
                c.CreatedAt, c.UsedAt, c.ReplacedAt
            )).ToListAsync(),
            WebAuthnCredentials: await db.WebAuthnCredentials.AsNoTracking().Select(c => new BackupWebAuthnCredential(
                c.Id, c.UserId, Convert.ToBase64String(c.CredentialId), Convert.ToBase64String(c.PublicKey),
                c.SignCount, c.FriendlyName, c.Transports,
                c.CreatedAt, c.LastUsedAt, c.RevokedAt
            )).ToListAsync(),
            AuditEvents: await db.AuditEvents.AsNoTracking().Select(e => new BackupAuditEvent(
                e.Id, e.UserId, e.DeviceId, e.EventType,
                e.EventData, e.IpAddress, e.UserAgent, e.CreatedAt
            )).ToListAsync(),
            VaultIconLibraries: await db.VaultIconLibraries.AsNoTracking().Select(l => new BackupVaultIconLibrary(
                l.UserId, Convert.ToBase64String(l.EncryptedPayload), l.Version,
                l.CreatedAt, l.UpdatedAt
            )).ToListAsync()
        );

        await transaction.CommitAsync();
        return data;
    }

    /// <summary>Describes the first account whose stored KDF parameters are out of range, or null if all are fine.</summary>
    private static string? FindUnacceptableKdf(BackupData data)
    {
        foreach (var user in data.Users)
        {
            var problem = KdfConfigValidator.ValidateStored(user.PasswordKdfConfig);
            if (problem is not null)
                return $"Backup rejected: the password KDF parameters of account {user.Email} are not acceptable ({problem}).";
        }
        return null;
    }

    public static async Task<IResult> RestoreBackup(
        IFormFile file,
        [Microsoft.AspNetCore.Mvc.FromForm] string password,
        ClaimsPrincipal principal,
        AppDbContext db,
        IAuditService audit,
        HttpContext httpContext)
    {
        var adminId = DeviceAuthHelper.GetUserId(principal);

        // Parse header
        BackupFileHeader header;
        try
        {
            await using var stream = file.OpenReadStream();
            header = (await JsonSerializer.DeserializeAsync<BackupFileHeader>(stream, JsonOpts))!;
        }
        catch
        {
            return Results.BadRequest(new { Error = "Invalid backup file format" });
        }

        if (header.Format != BackupFormat)
            return Results.BadRequest(new { Error = $"Unknown backup format: {header.Format}" });

        // Decrypt
        byte[] json;
        try
        {
            var salt = Convert.FromBase64String(header.Salt);
            var key = Argon2Kdf.DeriveKey(Encoding.UTF8.GetBytes(password), salt, KdfConfig.Default);
            json = AesGcmHelper.Decrypt(key, header.Payload);
        }
        catch
        {
            return Results.BadRequest(new { Error = "Incorrect backup password or corrupted file" });
        }

        BackupData data;
        try
        {
            data = JsonSerializer.Deserialize<BackupData>(json, JsonOpts)!;
        }
        catch
        {
            return Results.BadRequest(new { Error = "Backup data is corrupted" });
        }

        // Refuse a backup that would reinstate password KDF parameters the server no longer accepts. Checked
        // before anything is touched, so a rejected restore leaves the database as it was. (Backups taken
        // from accounts with out-of-range parameters, which the server could once store, cannot be restored.)
        if (FindUnacceptableKdf(data) is { } kdfProblem)
            return Results.BadRequest(new { Error = kdfProblem });

        // Older servers could hold accounts whose emails differ only by case.
        if (data.Users.GroupBy(u => EmailAddress.Normalize(u.Email)).FirstOrDefault(g => g.Count() > 1) is { } duplicate)
            return Results.BadRequest(new { Error = $"Backup rejected: it holds {duplicate.Count()} accounts for {duplicate.Key}." });

        // The restore replaces this account. On another server the backup holds the admin under another ID, or not at all;
        // on the same one the address may have changed since.
        var adminEmail = await db.Users.Where(u => u.Id == adminId).Select(u => u.Email).SingleOrDefaultAsync();
        var restoredAdminId = (data.Users.FirstOrDefault(u => u.Id == adminId)
            ?? data.Users.FirstOrDefault(u => EmailAddress.Normalize(u.Email) == adminEmail))?.Id;

        // Restore within a transaction; a failure rolls it back
        await using var transaction = await db.Database.BeginTransactionAsync();

        // Clear existing data
        await db.AuditEvents.ExecuteDeleteAsync();
        await db.WebAuthnCredentials.ExecuteDeleteAsync();
        await db.WebAuthnCeremonies.ExecuteDeleteAsync();
        await db.RecoveryCodes.ExecuteDeleteAsync();
        await db.RecoverySessions.ExecuteDeleteAsync();
        await db.PasswordResetSessions.ExecuteDeleteAsync();
        await db.VaultIconLibraries.ExecuteDeleteAsync();
        await db.VaultKeyEnvelopes.ExecuteDeleteAsync();
        await db.VaultEntries.ExecuteDeleteAsync();
        await db.RefreshTokens.ExecuteDeleteAsync();
        await db.LoginSessions.ExecuteDeleteAsync();
        await db.RegistrationSessions.ExecuteDeleteAsync();
        await db.Devices.ExecuteDeleteAsync();
        await db.Users.ExecuteDeleteAsync();

        // Insert backup data
        foreach (var u in data.Users)
        {
            db.Users.Add(new Domain.Entities.User
            {
                Id = u.Id, Email = u.Email,
                PasswordVerifier = Convert.FromBase64String(u.PasswordVerifier),
                PasswordKdfConfig = u.PasswordKdfConfig,
                Role = Enum.Parse<Domain.Entities.UserRole>(u.Role),
                RecoveryCodeSalt = u.RecoveryCodeSalt,
                DisabledAt = u.DisabledAt, ForcePasswordReset = u.ForcePasswordReset,
                CreatedAt = u.CreatedAt, UpdatedAt = u.UpdatedAt, LastLoginAt = u.LastLoginAt,
            });
        }

        foreach (var d in data.Devices)
        {
            db.Devices.Add(new Domain.Entities.Device
            {
                Id = d.Id, UserId = d.UserId, DeviceName = d.DeviceName,
                Platform = d.Platform, ClientType = d.ClientType,
                Status = Enum.Parse<Domain.Entities.DeviceStatus>(d.Status),
                DevicePublicKey = d.DevicePublicKey,
                CreatedAt = d.CreatedAt, ApprovedAt = d.ApprovedAt,
                LastSeenAt = d.LastSeenAt, RevokedAt = d.RevokedAt,
            });
        }

        foreach (var e in data.VaultEntries)
        {
            db.VaultEntries.Add(new Domain.Entities.VaultEntry
            {
                Id = e.Id, UserId = e.UserId,
                EntryPayload = Convert.FromBase64String(e.EntryPayload),
                EntryVersion = e.EntryVersion, SortOrder = e.SortOrder,
                CreatedAt = e.CreatedAt, UpdatedAt = e.UpdatedAt, DeletedAt = e.DeletedAt,
            });
        }

        foreach (var e in data.VaultKeyEnvelopes)
        {
            db.VaultKeyEnvelopes.Add(new Domain.Entities.VaultKeyEnvelope
            {
                Id = e.Id, UserId = e.UserId, DeviceId = e.DeviceId,
                EnvelopeType = Enum.Parse<Domain.Entities.EnvelopeType>(e.EnvelopeType),
                WrappedKeyPayload = Convert.FromBase64String(e.WrappedKeyPayload),
                CreatedAt = e.CreatedAt, RevokedAt = e.RevokedAt,
            });
        }

        foreach (var c in data.RecoveryCodes)
        {
            db.RecoveryCodes.Add(new Domain.Entities.RecoveryCode
            {
                Id = c.Id, UserId = c.UserId, CodeHash = c.CodeHash,
                CodeSlot = c.CodeSlot, CreatedAt = c.CreatedAt,
                UsedAt = c.UsedAt, ReplacedAt = c.ReplacedAt,
            });
        }

        foreach (var c in data.WebAuthnCredentials)
        {
            db.WebAuthnCredentials.Add(new Domain.Entities.WebAuthnCredential
            {
                Id = c.Id, UserId = c.UserId,
                CredentialId = Convert.FromBase64String(c.CredentialId),
                PublicKey = Convert.FromBase64String(c.PublicKey),
                SignCount = c.SignCount, FriendlyName = c.FriendlyName,
                Transports = c.Transports,
                CreatedAt = c.CreatedAt, LastUsedAt = c.LastUsedAt, RevokedAt = c.RevokedAt,
            });
        }

        foreach (var e in data.AuditEvents)
        {
            db.AuditEvents.Add(new Domain.Entities.AuditEvent
            {
                Id = e.Id, UserId = e.UserId, DeviceId = e.DeviceId,
                EventType = e.EventType, EventData = e.EventData,
                IpAddress = e.IpAddress, UserAgent = e.UserAgent, CreatedAt = e.CreatedAt,
            });
        }

        // Optional in the format (backups from before icon libraries
        // landed won't carry this array — treat null as empty).
        if (data.VaultIconLibraries is not null)
        {
            foreach (var l in data.VaultIconLibraries)
            {
                db.VaultIconLibraries.Add(new Domain.Entities.VaultIconLibrary
                {
                    UserId = l.UserId,
                    EncryptedPayload = Convert.FromBase64String(l.EncryptedPayload),
                    Version = l.Version,
                    CreatedAt = l.CreatedAt,
                    UpdatedAt = l.UpdatedAt,
                });
            }
        }

        // Log the restore event
        audit.LogEvent(AuditEvents.BackupRestored, restoredAdminId,
            eventData: new { UserCount = data.Users.Count, EntryCount = data.VaultEntries.Count, RestoredBy = adminEmail },
            ipAddress: httpContext.Connection.RemoteIpAddress?.ToString());

        await db.SaveChangesAsync();
        // The format has no key hashes, and a backup from before them may hold duplicates.
        var duplicateDevices = await DeviceKeyUpgrade.RunAsync(db);
        await transaction.CommitAsync();
        UpgradeLog.DuplicateDevices(duplicateDevices);

        return Results.Ok(new { RestoredUsers = data.Users.Count, RestoredEntries = data.VaultEntries.Count });
    }
}
