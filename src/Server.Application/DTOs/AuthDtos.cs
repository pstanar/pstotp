namespace PsTotp.Server.Application.DTOs;

// --- Registration ---

public sealed record BeginRegistrationRequest(string Email);

public sealed record BeginRegistrationResponse(Guid RegistrationSessionId, bool EmailVerificationRequired, string? VerificationCode = null);

public sealed record VerifyEmailRequest(Guid RegistrationSessionId, string VerificationCode);

public sealed record VerifyEmailResponse(bool Verified);

public sealed record KdfConfigDto(string Algorithm, int MemoryMb, int Iterations, int Parallelism, string Salt);

public sealed record PasswordVerifierDto(string Verifier, KdfConfigDto Kdf);

public sealed record EnvelopeDto(string Ciphertext, string Nonce, int Version);

public sealed record DeviceDto(string DeviceName, string Platform, string ClientType, string DevicePublicKey);

public sealed record RecoveryDto(
    string RecoveryEnvelopeCiphertext,
    string RecoveryEnvelopeNonce,
    int RecoveryEnvelopeVersion,
    List<string> RecoveryCodeHashes,
    string? RecoveryCodeSalt = null);

public sealed record RegisterRequest(
    Guid? RegistrationSessionId,
    string Email,
    PasswordVerifierDto PasswordVerifier,
    EnvelopeDto PasswordEnvelope,
    DeviceDto Device,
    EnvelopeDto DeviceEnvelope,
    RecoveryDto Recovery);

// --- Proof of the device key, see DeviceProof ---

public sealed record DeviceChallengeDto(int Version, string PublicKey);

public sealed record DeviceProofDto(int Version, string Proof);

// --- Login ---

public sealed record LoginRequest(string Email, DeviceDto Device);

public sealed record LoginChallengeResponse(Guid LoginSessionId, LoginChallenge Challenge, DeviceChallengeDto DeviceChallenge);

public sealed record LoginChallenge(string Nonce, KdfConfigDto Kdf);

public sealed record LoginCompleteRequest(Guid LoginSessionId, string ClientProof, DeviceProofDto? DeviceProof = null);

public sealed record LoginDeviceInfo(Guid DeviceId, string Status, bool PersistentKeyAllowed);

/// <param name="RecoveryOutdated">
/// The recovery envelope is older than the password, so it can't be opened with it: recovery would fail until the user
/// regenerates the recovery codes or changes the password.
/// </param>
public sealed record LoginEnvelopes(EnvelopeDto? Password, EnvelopeDto? Device, bool RecoveryOutdated = false);

// --- Password Change ---

public sealed record PasswordChangeRequest(
    VerifierProof CurrentProof,
    PasswordVerifierDto NewVerifier,
    EnvelopeDto NewPasswordEnvelope,
    // Required: the recovery envelope is wrapped under a key derived from the password, so it must move
    // with it. Declared nullable because JSON can omit it; the endpoint answers 400 when it is missing.
    EnvelopeDto? NewRecoveryEnvelope);

public sealed record PasswordChangeResponse(string? AccessToken, string? RefreshToken);

// --- Token ---

public sealed record RefreshRequest(string? RefreshToken);

public sealed record RefreshResponse(string? AccessToken, string? RefreshToken);

public sealed record RegisterResponse(Guid UserId, Guid DeviceId, string? AccessToken, string? RefreshToken);

public sealed record LoginCompleteResponse(
    Guid UserId,
    string? AccessToken,
    string? RefreshToken,
    LoginDeviceInfo Device,
    LoginEnvelopes? Envelopes,
    Guid? ApprovalRequestId,
    string? Role = null,
    bool ForcePasswordReset = false);

// --- Password Reset ---

public sealed record BeginPasswordResetRequest(string Email, DeviceDto? Device);

public sealed record BeginPasswordResetResponse(
    Guid ResetSessionId, bool CodeSent, string? VerificationCode, DeviceChallengeDto DeviceChallenge);

public sealed record VerifyPasswordResetCodeRequest(Guid ResetSessionId, string VerificationCode, DeviceProofDto? DeviceProof = null);

public sealed record VerifyPasswordResetCodeResponse(bool Verified, KdfConfigDto? Kdf, EnvelopeDto? DeviceEnvelope);

public sealed record CompletePasswordResetRequest(
    Guid ResetSessionId,
    PasswordVerifierDto NewVerifier,
    EnvelopeDto NewPasswordEnvelope,
    // Required, and declared nullable, for the same reasons as in PasswordChangeRequest
    EnvelopeDto? NewRecoveryEnvelope);
