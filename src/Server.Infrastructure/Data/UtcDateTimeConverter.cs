using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace PsTotp.Server.Infrastructure.Data;

/// <summary>
/// All dates in the database are UTC, but only PostgreSQL returns them marked as such. Unmarked, they are sent to
/// clients without a "Z", and a browser reads those as local time.
/// </summary>
public sealed class UtcDateTimeConverter() : ValueConverter<DateTime, DateTime>(
    value => AsUtc(value),
    value => AsUtc(value))
{
    public static DateTime AsUtc(DateTime value) => value.Kind == DateTimeKind.Unspecified
        ? DateTime.SpecifyKind(value, DateTimeKind.Utc)
        : value.ToUniversalTime();
}
