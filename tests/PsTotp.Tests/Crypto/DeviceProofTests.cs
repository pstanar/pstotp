using System.Security.Cryptography;
using System.Text.Json;
using PsTotp.Server.Application.Crypto;
using PsTotp.Server.Application.DTOs;
using PsTotp.Tests.Infrastructure;

namespace PsTotp.Tests.Crypto;

/// <summary>The proof that a device holds its private key. The vectors are shared with the web and Android clients.</summary>
[TestClass]
public class DeviceProofTests
{
    private static readonly Guid Session = Guid.Parse("01234567-89ab-cdef-fedc-ba9876543210");

    private readonly byte[] _serverKey = DeviceProof.NewKey();
    private readonly string _deviceKey = TestDeviceKeys.New();

    [TestMethod]
    public void Matches_The_Shared_Vectors_From_Both_Sides()
    {
        using var file = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "device-identity-vectors.json")));
        var proofs = file.RootElement.GetProperty("proofs").EnumerateArray().ToList();
        Assert.HasCount(4, proofs);
        foreach (var v in proofs)
        {
            string Text(string name) => v.GetProperty(name).GetString()!;
            var (server, device) = (Convert.FromBase64String(Text("serverPublic")), Convert.FromBase64String(Text("devicePublic")));
            using var serverKey = Import(Text("serverPrivate"));
            using var deviceKey = Import(Text("devicePrivate"));

            var fromServer = DeviceProof.Compute(serverKey, device, Text("purpose"), v.GetProperty("sessionId").GetGuid(), server, device);
            var fromDevice = DeviceProof.Compute(deviceKey, server, Text("purpose"), v.GetProperty("sessionId").GetGuid(), server, device);

            Assert.AreEqual(Text("proof"), Convert.ToBase64String(fromServer), Text("purpose"));
            Assert.AreEqual(Text("proof"), Convert.ToBase64String(fromDevice), Text("purpose"));
            Assert.AreEqual(Text("serverPublic"), DeviceProof.Challenge(Convert.FromBase64String(Text("serverPrivate"))).PublicKey);
            Assert.IsTrue(DeviceProof.IsValid(Convert.FromBase64String(Text("serverPrivate")), Text("devicePublic"), Text("purpose"),
                v.GetProperty("sessionId").GetGuid(), new DeviceProofDto(1, Text("proof"))));
        }
    }

    [TestMethod]
    public void A_Valid_Proof_Counts_Only_For_Its_Own_Exchange()
    {
        var proof = Prove();

        Assert.IsTrue(DeviceProof.IsValid(_serverKey, _deviceKey, DeviceProof.Login, Session, proof));
        Assert.IsFalse(DeviceProof.IsValid(_serverKey, _deviceKey, DeviceProof.Passkey, Session, proof), "another purpose");
        Assert.IsFalse(DeviceProof.IsValid(_serverKey, _deviceKey, DeviceProof.Login, Guid.NewGuid(), proof), "another session");
        Assert.IsFalse(DeviceProof.IsValid(_serverKey, TestDeviceKeys.New(), DeviceProof.Login, Session, proof), "another device");
        Assert.IsFalse(DeviceProof.IsValid(DeviceProof.NewKey(), _deviceKey, DeviceProof.Login, Session, proof), "another challenge");
    }

    [TestMethod]
    public void Anything_Malformed_Is_Not_Valid()
    {
        var proof = Prove();
        var offCurve = Convert.FromBase64String(_deviceKey);
        offCurve[64] ^= 1;

        Assert.IsFalse(DeviceProof.IsValid(_serverKey, _deviceKey, DeviceProof.Login, Session, null), "no proof");
        Assert.IsFalse(DeviceProof.IsValid(null, _deviceKey, DeviceProof.Login, Session, proof), "no server key");
        Assert.IsFalse(DeviceProof.IsValid(_serverKey, _deviceKey, DeviceProof.Login, Session, proof with { Version = 2 }), "version 2");
        foreach (var text in new[] { null!, "", "not base64!", Convert.ToBase64String(new byte[31]), Convert.ToBase64String(new byte[33]) })
            Assert.IsFalse(DeviceProof.IsValid(_serverKey, _deviceKey, DeviceProof.Login, Session, new DeviceProofDto(1, text)), text ?? "null");
        Assert.IsFalse(DeviceProof.IsValid(_serverKey, null, DeviceProof.Login, Session, proof), "no device key");
        Assert.IsFalse(DeviceProof.IsValid(_serverKey, Convert.ToBase64String(offCurve), DeviceProof.Login, Session, proof), "off the curve");
    }

    private DeviceProofDto Prove() =>
        TestDeviceKeys.Prove(_deviceKey, DeviceProof.Challenge(_serverKey), DeviceProof.Login, Session)!;

    private static ECDiffieHellman Import(string pkcs8)
    {
        var key = ECDiffieHellman.Create();
        key.ImportPkcs8PrivateKey(Convert.FromBase64String(pkcs8), out _);
        return key;
    }
}
