namespace PsTotp.Server.Domain.Entities;

public class PasswordResetSession
{
    public Guid Id { get; set; }
    public required string Email { get; set => field = EmailAddress.Normalize(value); }
    public required string VerificationCode { get; set; }
    public bool IsVerified { get; set; }
    public Guid? DeviceId { get; set; }
    /// <summary>The server's private key of the device challenge, in PKCS#8.</summary>
    public byte[]? DeviceChallengeKey { get; set; }
    /// <summary>The device proved its key along with the code. Without that, the reset can't be completed.</summary>
    public bool DeviceProven { get; set; }
    public DateTime CreatedAt { get; set; }
    public DateTime ExpiresAt { get; set; }
    public bool IsCompleted { get; set; }
    public int FailedVerifyAttempts { get; set; }
}
