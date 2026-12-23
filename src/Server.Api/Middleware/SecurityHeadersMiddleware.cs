namespace PsTotp.Server.Api.Middleware;

/// <summary>
/// Limits what the page that holds the vault key may load and who may frame it: a second line of defence should
/// hostile script or markup ever get into it.
/// </summary>
public class SecurityHeadersMiddleware(RequestDelegate next)
{
    private static readonly string ContentSecurityPolicy = string.Join("; ",
        "default-src 'self'",
        "script-src 'self' 'wasm-unsafe-eval'", // Argon2 runs as WebAssembly
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data: blob:", // entry icons, QR images
        "font-src 'self' data:", // the build inlines small fonts
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'");

    public Task InvokeAsync(HttpContext context)
    {
        var headers = context.Response.Headers;
        headers.ContentSecurityPolicy = ContentSecurityPolicy;
        headers.XFrameOptions = "DENY";
        headers.XContentTypeOptions = "nosniff";
        // Not no-referrer: with it, Firefox sends "Origin: null" for the tab-close beacon, which is then refused.
        headers["Referrer-Policy"] = "same-origin";
        return next(context);
    }
}
