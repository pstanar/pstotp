using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PsTotp.Server.Application.Crypto;

namespace PsTotp.Tests.Crypto;

/// <summary>
/// The clients compute the approval code of a device; the server never does. This checks their shared vectors with an
/// implementation of its own.
/// </summary>
[TestClass]
public class ApprovalCodeVectorTests
{
    private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    [TestMethod]
    public void The_Vectors_Match_The_Documented_Construction()
    {
        using var file = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "device-identity-vectors.json")));
        var vectors = file.RootElement.GetProperty("approvalCodes").EnumerateArray().ToList();
        Assert.HasCount(4, vectors);
        foreach (var v in vectors)
        {
            string Text(string name) => v.GetProperty(name).GetString()!;
            var salt = SHA256.HashData([.. "device-approval-code-v1"u8, 0, .. Encoding.UTF8.GetBytes(Text("email").Trim().ToLowerInvariant())])[..16];
            var hash = Argon2Kdf.DeriveKey(Encoding.ASCII.GetBytes(Text("devicePublicKey")), salt, KdfConfig.Default);
            var bits = string.Concat(hash.Take(5).Select(b => b.ToString("b8", CultureInfo.InvariantCulture)));
            var code = string.Concat(Enumerable.Range(0, 8).Select(i => Alphabet[Convert.ToInt32(bits.Substring(i * 5, 5), 2)]));

            Assert.AreEqual(Text("salt"), Convert.ToBase64String(salt));
            Assert.AreEqual(Text("hash"), Convert.ToBase64String(hash));
            Assert.AreEqual(Text("code"), code);
        }
    }
}
