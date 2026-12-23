namespace PsTotp.Server.Domain;

public static class EmailAddress
{
    /// <summary>
    /// The one spelling of an address that is stored and looked up. Entities apply it when their email is set;
    /// apply it to whatever comes from outside before comparing or querying.
    /// </summary>
    public static string Normalize(string email) => email.Trim().ToLowerInvariant();
}
