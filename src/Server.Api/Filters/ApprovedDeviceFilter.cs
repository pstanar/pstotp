using PsTotp.Server.Api.EndPoints;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Server.Api.Filters;

/// <summary>
/// Refuses every protected endpoint to a device that isn't approved (401 or 403, see
/// <see cref="DeviceAuthHelper.RejectIfDeviceNotApproved"/>). It sits on the route groups, so a new endpoint is
/// covered without doing anything. A pending device needs none of them: it signs in again once it is approved.
/// </summary>
public class ApprovedDeviceFilter : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var httpContext = context.HttpContext;
        var db = httpContext.RequestServices.GetRequiredService<AppDbContext>();
        return await DeviceAuthHelper.RejectIfDeviceNotApproved(httpContext.User, db) ?? await next(context);
    }
}
