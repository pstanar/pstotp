namespace PsTotp.Server.Application.DTOs;

/// <summary>Regenerating recovery codes needs a step-up proof of the current password, like a password change.</summary>
public sealed record RecoveryCodeRegenerateRequest(RecoveryDto RotatedRecovery, VerifierProof? CurrentProof);

public sealed record RecoveryCodeRegenerateResponse(DateTime RotatedAt);

public sealed record RecoveryRedeemRequest(
    string Email,
    string RecoveryCode,
    VerifierProof VerifierProof);

public sealed record VerifierProof(Guid LoginSessionId, string ClientProof);

public sealed record RecoveryRedeemResponse(
    Guid RecoverySessionId,
    bool RequiresWebAuthn,
    DateTime ReleaseEarliestAt);

public sealed record RecoveryMaterialRequest(DeviceDto ReplacementDevice);

public sealed record RecoveryMaterialResponse(
    string Status,
    EnvelopeDto? RecoveryEnvelope,
    Guid? ReplacementDeviceId,
    DateTime? ReleaseEarliestAt);

public sealed record RecoveryCompleteRequest(
    Guid ReplacementDeviceId,
    EnvelopeDto DeviceEnvelope,
    RecoveryDto RotatedRecovery);
