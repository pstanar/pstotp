using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Application.DTOs;

namespace PsTotp.Tests.Crypto;

[TestClass]
public class KdfConfigValidatorTests
{
    private static readonly string Salt16 = Convert.ToBase64String(new byte[16]);

    private static KdfConfigDto Kdf(string alg = "argon2id", int mem = 64, int it = 3, int par = 4, string? salt = null)
        => new(alg, mem, it, par, salt ?? Salt16);

    [TestMethod]
    public void Default_Parameters_Are_Accepted() => Assert.IsNull(KdfConfigValidator.Validate(Kdf()));

    [TestMethod]
    public void Floors_And_Ceilings_Are_Inclusive()
    {
        Assert.IsNull(KdfConfigValidator.Validate(Kdf(mem: 32, it: 2, par: 1)));
        Assert.IsNull(KdfConfigValidator.Validate(Kdf(mem: 256, it: 10, par: 16)));
    }

    [TestMethod]
    public void Null_Is_Rejected() => Assert.IsNotNull(KdfConfigValidator.Validate(null));

    [TestMethod]
    [DataRow("argon2i", 64, 3, 4)]
    [DataRow("", 64, 3, 4)]
    [DataRow("argon2id", 31, 3, 4)]
    [DataRow("argon2id", 257, 3, 4)]
    [DataRow("argon2id", 64, 1, 4)]
    [DataRow("argon2id", 64, 11, 4)]
    [DataRow("argon2id", 64, 3, 0)]
    [DataRow("argon2id", 64, 3, 17)]
    [DataRow("argon2id", int.MaxValue, 3, 4)]
    [DataRow("argon2id", 1, 1, 1)]
    public void Out_Of_Range_Parameters_Are_Rejected(string alg, int mem, int it, int par)
        => Assert.IsNotNull(KdfConfigValidator.Validate(Kdf(alg, mem, it, par)));

    [TestMethod]
    [DataRow("")]
    [DataRow("not base64!!")]
    public void Bad_Salt_Is_Rejected(string salt) => Assert.IsNotNull(KdfConfigValidator.Validate(Kdf(salt: salt)));

    [TestMethod]
    public void Short_Salt_Is_Rejected() =>
        Assert.IsNotNull(KdfConfigValidator.Validate(Kdf(salt: Convert.ToBase64String(new byte[15]))));

    [TestMethod]
    public void Oversized_Salt_Is_Rejected() =>
        Assert.IsNotNull(KdfConfigValidator.Validate(Kdf(salt: Convert.ToBase64String(new byte[65]))));
}
