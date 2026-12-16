using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Tests.Infrastructure;

/// <summary>
/// Checks that need no database server: that each provider's migrations still describe the model, and that the
/// model is one every provider can create.
/// </summary>
[TestClass]
public class MigrationModelTests
{
    private static AppDbContext ContextFor(string provider)
    {
        var builder = new DbContextOptionsBuilder<AppDbContext>();
        switch (provider)
        {
            case "postgres":
                builder.UseNpgsql("Host=localhost;Database=unused",
                    o => o.MigrationsAssembly("PsTotp.Server.Infrastructure.Postgres"));
                break;
            case "sqlserver":
                builder.UseSqlServer("Server=localhost;Database=unused",
                    o => o.MigrationsAssembly("PsTotp.Server.Infrastructure.SqlServer"));
                break;
            case "mysql":
                builder.UseMySQL("Server=localhost;Database=unused",
                    o => o.MigrationsAssembly("PsTotp.Server.Infrastructure.MySql"));
                break;
            default:
                builder.UseSqlite("Data Source=:memory:",
                    o => o.MigrationsAssembly("PsTotp.Server.Infrastructure.Sqlite"));
                break;
        }
        return new AppDbContext(builder.Options);
    }

    [TestMethod]
    [DataRow("sqlite")]
    [DataRow("postgres")]
    [DataRow("sqlserver")]
    [DataRow("mysql")]
    public void The_Migrations_Describe_The_Model(string provider)
    {
        // Fails when the model changed without a migration, or a migration was edited by hand and no longer agrees
        // with it. The fix is `dotnet ef migrations add ...` for the named provider.
        using var db = ContextFor(provider);

        Assert.IsFalse(db.Database.HasPendingModelChanges(),
            $"The {provider} migrations do not match the model: add a migration, or fix the snapshot.");
    }

    [TestMethod]
    [DataRow("sqlite")]
    [DataRow("sqlserver")]
    public void No_Table_Is_Reachable_From_Another_By_Two_Cascade_Paths(string provider)
    {
        // SQL Server refuses a foreign key that would give a table two cascading routes from the same parent
        // ("may cause cycles or multiple cascade paths"), so a model that has one cannot be created there at
        // all. It went unnoticed once because the other providers accept it; check the model, not a server.
        using var db = ContextFor(provider);
        var model = db.GetService<IDesignTimeModel>().Model;

        var cascades = model.GetEntityTypes()
            .SelectMany(e => e.GetForeignKeys())
            .Where(fk => fk.DeleteBehavior == DeleteBehavior.Cascade)
            .ToList();

        var violations = new List<string>();
        foreach (var root in model.GetEntityTypes())
        {
            var paths = new Dictionary<IReadOnlyEntityType, int>();
            Walk(root, cascades, paths);
            violations.AddRange(paths.Where(p => p.Value > 1)
                .Select(p => $"{root.ShortName()} reaches {p.Key.ShortName()} by {p.Value} cascade paths"));
        }

        Assert.IsEmpty(violations, string.Join("; ", violations));
    }

    private static void Walk(IReadOnlyEntityType from, List<IForeignKey> cascades, Dictionary<IReadOnlyEntityType, int> paths)
    {
        foreach (var fk in cascades.Where(c => c.PrincipalEntityType == from))
        {
            paths[fk.DeclaringEntityType] = paths.GetValueOrDefault(fk.DeclaringEntityType) + 1;
            if (fk.DeclaringEntityType != from)
                Walk(fk.DeclaringEntityType, cascades, paths);
        }
    }
}
