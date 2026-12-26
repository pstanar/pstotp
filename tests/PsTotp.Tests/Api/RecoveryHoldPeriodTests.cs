using Microsoft.EntityFrameworkCore;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

/// <summary>However long the configured hold is, there is time to finish the recovery once it ends.</summary>
[TestClass]
public class RecoveryHoldPeriodTests : IntegrationTestBase
{
    public TestContext TestContext { get; set; } = null!;

    protected override Dictionary<string, string?> GetAdditionalConfig() => new()
    {
        ["Recovery:HoldPeriodHours"] = "100",
    };

    [TestMethod]
    public async Task A_Long_Hold_Still_Leaves_Two_Days_To_Finish()
    {
        var email = NewEmail();
        await RegisterTestUserAsync(email);
        var sessionId = await StartRecoveryAsync(email);

        var (scope, db) = GetDbContext();
        using (scope)
        {
            var session = await db.RecoverySessions.SingleAsync(s => s.Id == sessionId, TestContext.CancellationToken);
            Assert.AreEqual(TimeSpan.FromHours(48), session.ExpiresAt - session.ReleaseEarliestAt);
        }
    }
}
