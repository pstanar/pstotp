using Microsoft.Extensions.Configuration;
using PsTotp.Server.Api;

namespace PsTotp.Tests.Api;

[TestClass]
public class ExternalConfigFileTests
{
    private readonly string _file = Path.Combine(Path.GetTempPath(), $"pstotp-config-{Guid.NewGuid():N}.json");

    [TestCleanup]
    public void TestTearDown() => File.Delete(_file);

    [TestMethod]
    [DataRow("--config")]
    [DataRow("--ConfigFile")]
    public void File_Named_On_The_Command_Line_Is_Loaded(string flag)
    {
        File.WriteAllText(_file, """{ "Marker": "from-file" }""");

        Assert.AreEqual("from-file", Load(flag, _file)["Marker"]);
    }

    [TestMethod]
    [DataRow("--config")]
    [DataRow("--ConfigFile")]
    [DataRow("--PsTotpConfigFile")]
    public void Named_File_That_Is_Missing_Stops_Startup(string flag)
    {
        Assert.ThrowsExactly<FileNotFoundException>(() => Load(flag, _file));
    }

    [TestMethod]
    public void Setting_Called_Config_From_Elsewhere_Is_Not_The_Command_Line_Flag()
    {
        // An environment variable CONFIG, set on the host for something else, arrives like this.
        var configuration = new ConfigurationManager();
        configuration.AddInMemoryCollection([KeyValuePair.Create("CONFIG", (string?)_file)]);

        AppBuilder.AddExternalConfigFile(configuration, []);
    }

    private static ConfigurationManager Load(string flag, string path)
    {
        var configuration = new ConfigurationManager();
        configuration.AddCommandLine([flag, path]);
        AppBuilder.AddExternalConfigFile(configuration, [flag, path]);
        return configuration;
    }
}
