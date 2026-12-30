using System.Collections.Concurrent;
using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using PsTotp.Server.Api;
using PsTotp.Server.Infrastructure.Data;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Api;

[TestClass]
public class ReadinessTests
{
    // No schema until a test creates it: the Testing environment never applies migrations on startup.
    private readonly TestDatabase _database = new();
    private readonly CapturedLog _log = new();

    [TestCleanup]
    public void TestTearDown() => _database.Dispose();

    [TestMethod]
    public async Task Ready_Is_Unavailable_While_The_Schema_Is_Missing()
    {
        using var factory = CreateFactory(_database.Options);
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/api/health/ready", TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Contains(m => m.Contains("waiting to be applied"), _log.Messages);

        // Liveness stays independent of the database.
        var live = await client.GetAsync("/api/health", TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, live.StatusCode);
    }

    [TestMethod]
    public async Task Ready_Is_Ok_Once_The_Migrations_Are_Applied()
    {
        using var factory = CreateFactory(_database.Options);
        using var client = factory.CreateClient();
        using (var scope = factory.Services.CreateScope())
            TestDatabase.CreateSchema(scope.ServiceProvider.GetRequiredService<AppDbContext>());

        var response = await client.GetAsync("/api/health/ready", TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
    }

    [TestMethod]
    public async Task Ready_Is_Unavailable_And_Says_Why_In_The_Log_When_The_Database_Is_Unreachable()
    {
        // Nothing listens on port 1.
        var unreachable = new DbContextOptionsBuilder<AppDbContext>()
            .UseNpgsql("Host=127.0.0.1;Port=1;Database=none;Username=none;Password=none;Timeout=2",
                o => o.MigrationsAssembly("PsTotp.Server.Infrastructure.Postgres"))
            .Options;
        using var factory = CreateFactory(unreachable);
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/api/health/ready", TestContext.CancellationToken);
        Assert.AreEqual(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Contains(m => m.Contains("could not be checked"), _log.Messages);

        // The caller learns nothing about the database.
        var body = await response.Content.ReadAsStringAsync(TestContext.CancellationToken);
        Assert.AreEqual("""{"status":"unavailable"}""", body);
    }

    private WebApplicationFactory<Program> CreateFactory(DbContextOptions<AppDbContext> options) =>
        new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseEnvironment("Testing");
                builder.ConfigureTestServices(services =>
                {
                    services.RemoveAll<AppDbContext>();
                    services.RemoveAll<DbContextOptions<AppDbContext>>();
                    services.RemoveAll<DbContextOptions>();
                    services.AddSingleton(options);
                    services.AddScoped<AppDbContext>();

                    services.RemoveAll<ILoggerFactory>();
                    services.AddSingleton<ILoggerFactory>(_ => new LoggerFactory([_log]));
                });
            });

    private sealed class CapturedLog : ILoggerProvider, ILogger
    {
        private readonly ConcurrentQueue<string> _messages = new();

        public IEnumerable<string> Messages => _messages;

        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Warning;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (IsEnabled(logLevel))
                _messages.Enqueue(formatter(state, exception));
        }

        public void Dispose()
        {
        }
    }

    public TestContext TestContext { get; set; } = null!;
}
