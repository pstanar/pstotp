namespace PsTotp.Server.Domain.Entities;

public class LoginSession
{
    public Guid Id { get; set; }
    public required string Email { get; set => field = EmailAddress.Normalize(value); }
    public required byte[] Nonce { get; set; }
    public DateTime CreatedAt { get; set; }
    public DateTime ExpiresAt { get; set; }
    public bool IsCompleted { get; set; }
    /// <summary>The device that asked for the challenge, as JSON. It is registered only once the proof succeeds.</summary>
    public string? DeviceJson { get; set; }
    /// <summary>The server's private key of the device challenge, in PKCS#8.</summary>
    public byte[]? DeviceChallengeKey { get; set; }
}
