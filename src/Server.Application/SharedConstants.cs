namespace PsTotp.Server.Application;

public static class SharedConstants
{
    // JWT claim type for device identity
    public const string DeviceIdClaim = "device_id";

    // Which rules the sign-in behind an access token passed. Raise it to refuse the tokens of older servers; clients
    // that are still signed in get a new one with their refresh token.
    public const string TokenVersionClaim = "token_version";
    public const string TokenVersion = "2";

    // JWT issuer/audience defaults (when not configured)
    public const string DefaultJwtIssuer = "pstotp";
    public const string DefaultJwtAudience = "pstotp";

    // Role string used in JWT claims and authorization
    public const string AdminRole = "Admin";

    // Rate-limiter category keys
    public const string RateLimitLogin = "login";
    public const string RateLimitRecovery = "recovery";
    // Failed password proofs at the public recovery-redeem endpoint, keyed by email AND client address. Kept
    // apart from the recovery-code budget above, which only someone who has proved the password can spend:
    // otherwise anyone who knows an email could lock its owner out of recovery with garbage proofs. Per client,
    // so an attacker's failures do not block the owner connecting from elsewhere.
    public const string RateLimitRecoveryProof = "recovery_proof";
    // Failed step-up proofs (password change, recovery-code regeneration), keyed by user id. Separate from
    // login so someone holding a stolen access token cannot lock the owner out of signing in.
    public const string RateLimitStepUp = "step_up";
    // IP-keyed budgets — backstop for email-rotation abuse on the
    // public register / password-reset paths. The existing email-keyed
    // session limits (3 per email per 15 min) don't catch an attacker
    // who rotates emails.
    public const string RateLimitRegistrationIp = "registration_ip";
    public const string RateLimitPasswordResetIp = "password_reset_ip";
}
