using PsTotp.Server.Application.Crypto;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Crypto;

[TestClass]
public class DeviceKeyTests
{
    private static readonly byte[] Point = Convert.FromBase64String(TestDeviceKeys.New());

    [TestMethod]
    public void A_Point_On_The_Curve_Is_A_Key()
    {
        Assert.IsTrue(DeviceKey.TryDecode(Convert.ToBase64String(Point), out var decoded));
        CollectionAssert.AreEqual(Point, decoded);
        Assert.AreEqual(64, DeviceKey.Hash(Convert.ToBase64String(Point))!.Length);
        Assert.AreEqual(DeviceKey.Hash(Convert.ToBase64String(Point)), DeviceKey.Hash(" " + Convert.ToBase64String(Point)));
        Assert.AreNotEqual(DeviceKey.Hash(TestDeviceKeys.New()), DeviceKey.Hash(Convert.ToBase64String(Point)));
    }

    public static IEnumerable<object?[]> NotKeys()
    {
        yield return [null];
        yield return [""];
        yield return ["%%%"];
        yield return [Convert.ToBase64String(Point[..64])];
        yield return [Convert.ToBase64String([.. Point, 0])];
        yield return [Convert.ToBase64String([0x02, .. Point[1..]])];
        // Off the curve: another Y for the same X
        yield return [Convert.ToBase64String([.. Point[..64], (byte)(Point[64] ^ 1)])];
        yield return [Convert.ToBase64String([0x04, .. new byte[64]])];
        yield return [new string('A', 100_000)];
    }

    [TestMethod]
    [DynamicData(nameof(NotKeys))]
    public void Anything_Else_Is_Not(string? value)
    {
        Assert.IsFalse(DeviceKey.TryDecode(value, out _));
        Assert.IsNull(DeviceKey.Hash(value));
    }
}
