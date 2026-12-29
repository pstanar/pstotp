namespace PsTotp.Server.Domain.Entities;

public class Device
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public required string DeviceName { get; set; }
    public required string Platform { get; set; }
    public required string ClientType { get; set; }
    public required DeviceStatus Status { get; set; }
    public string? DevicePublicKey { get; set; }
    /// <summary>
    /// Hash of <see cref="DevicePublicKey"/>, unique within the account. Null for a revoked device, whose key may be used
    /// again, and for one without a usable key.
    /// </summary>
    public string? ActiveKeyHash { get; set; }
    public DateTime CreatedAt { get; set; }
    public DateTime? ApprovedAt { get; set; }
    public DateTime? LastSeenAt { get; set; }
    public DateTime? RevokedAt { get; set; }

    public User User { get; set; } = null!;

    public void Revoke()
    {
        Status = DeviceStatus.Revoked;
        RevokedAt = DateTime.UtcNow;
        ActiveKeyHash = null;
    }
}

public enum DeviceStatus
{
    Pending,
    Approved,
    Revoked
}
