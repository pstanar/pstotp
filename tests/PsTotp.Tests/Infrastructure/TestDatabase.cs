using System.Globalization;
using Microsoft.Data.Sqlite;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using MySql.Data.MySqlClient;
using Npgsql;
using PsTotp.Server.Infrastructure.Data;

namespace PsTotp.Tests.Infrastructure;

/// <summary>
/// The database behind one integration test. SQLite in memory by default; set <c>PSTOTP_TEST_DB</c> to
/// <c>postgres</c>, <c>sqlserver</c> or <c>mysql</c> (with <c>PSTOTP_TEST_DB_CONNECTION</c> pointing at a server,
/// any database) to run the same tests against a real provider. Each test then gets its own throwaway database,
/// which is dropped afterwards. The schema is always built from the provider's real migrations, so every run
/// also checks them.
/// </summary>
internal sealed class TestDatabase : IDisposable
{
    private enum Kind { Sqlite, Postgres, SqlServer, MySql }

    private readonly Kind _kind;
    private readonly string? _adminConnection;
    private readonly string? _databaseName;
    private readonly SqliteConnection? _sqlite;

    public DbContextOptions<AppDbContext> Options { get; }

    private readonly string? _sqliteFile;

    /// <param name="sqliteFile">
    /// Puts SQLite in a file, so that two connections can work at once. The in-memory database has only one.
    /// </param>
    public TestDatabase(bool sqliteFile = false)
    {
        var provider = Environment.GetEnvironmentVariable("PSTOTP_TEST_DB")?.Trim().ToLowerInvariant();
        _adminConnection = Environment.GetEnvironmentVariable("PSTOTP_TEST_DB_CONNECTION");
        _kind = provider switch
        {
            null or "" or "sqlite" => Kind.Sqlite,
            "postgres" => Kind.Postgres,
            "sqlserver" => Kind.SqlServer,
            "mysql" => Kind.MySql,
            _ => throw new InvalidOperationException($"Unknown PSTOTP_TEST_DB '{provider}' (sqlite, postgres, sqlserver or mysql)."),
        };
        if (_kind != Kind.Sqlite && string.IsNullOrEmpty(_adminConnection))
            throw new InvalidOperationException("PSTOTP_TEST_DB_CONNECTION is required for " + provider + ".");

        var builder = new DbContextOptionsBuilder<AppDbContext>();
        switch (_kind)
        {
            case Kind.Sqlite when sqliteFile:
                _sqliteFile = Path.Combine(Path.GetTempPath(), NewDatabaseName() + ".db");
                // Unpooled, so that the file can be deleted afterwards.
                builder.UseSqlite($"DataSource={_sqliteFile};Pooling=False", o => o.MigrationsAssembly("PsTotp.Server.Infrastructure.Sqlite"));
                break;
            case Kind.Sqlite:
                _sqlite = new SqliteConnection("DataSource=:memory:");
                _sqlite.Open();
                builder.UseSqlite(_sqlite, o => o.MigrationsAssembly("PsTotp.Server.Infrastructure.Sqlite"));
                break;
            case Kind.Postgres:
                _databaseName = NewDatabaseName();
                Execute($"CREATE DATABASE \"{_databaseName}\"");
                builder.UseNpgsql(
                    new NpgsqlConnectionStringBuilder(_adminConnection) { Database = _databaseName }.ConnectionString,
                    o => o.MigrationsAssembly("PsTotp.Server.Infrastructure.Postgres"));
                break;
            case Kind.SqlServer:
                _databaseName = NewDatabaseName();
                Execute($"CREATE DATABASE [{_databaseName}]");
                builder.UseSqlServer(
                    new SqlConnectionStringBuilder(_adminConnection) { InitialCatalog = _databaseName }.ConnectionString,
                    o => o.MigrationsAssembly("PsTotp.Server.Infrastructure.SqlServer"));
                break;
            case Kind.MySql:
                _databaseName = NewDatabaseName();
                Execute($"CREATE DATABASE `{_databaseName}`");
                builder.UseMySQL(
                    new MySqlConnectionStringBuilder(_adminConnection) { Database = _databaseName }.ConnectionString,
                    o => o.MigrationsAssembly("PsTotp.Server.Infrastructure.MySql"));
                break;
        }
        Options = builder.Options;
    }

    /// <summary>Creates the schema from the provider's real migrations.</summary>
    public static void CreateSchema(AppDbContext db) => db.Database.Migrate();

    public void Dispose()
    {
        _sqlite?.Dispose();
        if (_sqliteFile is not null) File.Delete(_sqliteFile);
        switch (_kind)
        {
            case Kind.Postgres:
                NpgsqlConnection.ClearAllPools();
                Execute($"DROP DATABASE IF EXISTS \"{_databaseName}\" WITH (FORCE)");
                break;
            case Kind.SqlServer:
                SqlConnection.ClearAllPools();
                Execute($"IF DB_ID(N'{_databaseName}') IS NOT NULL BEGIN ALTER DATABASE [{_databaseName}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{_databaseName}]; END");
                break;
            case Kind.MySql:
                MySqlConnection.ClearAllPools();
                Execute($"DROP DATABASE IF EXISTS `{_databaseName}`");
                break;
        }
    }

    private static string NewDatabaseName() => "pstotp_t_" + Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture);

    // The name is generated above (hex only), never from input.
#pragma warning disable CA2100
    private void Execute(string sql)
    {
        switch (_kind)
        {
            case Kind.Postgres:
            {
                using var connection = new NpgsqlConnection(_adminConnection);
                connection.Open();
                using var command = new NpgsqlCommand(sql, connection);
                command.ExecuteNonQuery();
                break;
            }
            case Kind.SqlServer:
            {
                using var connection = new SqlConnection(_adminConnection);
                connection.Open();
                using var command = new SqlCommand(sql, connection);
                command.ExecuteNonQuery();
                break;
            }
            default:
            {
                using var connection = new MySqlConnection(_adminConnection);
                connection.Open();
                using var command = new MySqlCommand(sql, connection);
                command.ExecuteNonQuery();
                break;
            }
        }
    }
#pragma warning restore CA2100
}
