using PsTotp.Server.Application.Services;

namespace PsTotp.Server.Infrastructure.Services;

/// <summary>
/// No-op email service used when no email provider is configured.
/// Returns IsConfigured = false so callers can deliver codes some other way: registration returns them inline,
/// password reset leaves them for the server's operator.
/// </summary>
public class NullEmailService : IEmailService
{
    public bool IsConfigured => false;

    public Task SendVerificationCodeAsync(string email, string code) =>
        Task.CompletedTask;
}
