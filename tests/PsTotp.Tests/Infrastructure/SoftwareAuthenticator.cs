using System.Buffers.Text;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace PsTotp.Tests.Infrastructure;

/// <summary>
/// A software WebAuthn authenticator (ES256, "none" attestation): enough to drive a real registration and
/// assertion ceremony through the server's FIDO2 library, with no browser and no hardware key.
/// </summary>
internal sealed class SoftwareAuthenticator : IDisposable
{
    public const string RpId = "localhost";
    public const string Origin = "http://localhost";

    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public byte[] CredentialId { get; } = RandomNumberGenerator.GetBytes(32);

    /// <summary>The attestation response a browser would send for <c>navigator.credentials.create()</c>.</summary>
    public JsonObject Register(string challenge, string origin = Origin)
    {
        var clientData = ClientData("webauthn.create", challenge, origin);
        var authData = AuthenticatorData(flags: 0x41, signCount: 0, includeCredential: true); // user present + attested credential data

        var attestation = new CborWriter(CborConformanceMode.Ctap2Canonical);
        attestation.WriteStartMap(3);
        attestation.WriteTextString("fmt");
        attestation.WriteTextString("none");
        attestation.WriteTextString("attStmt");
        attestation.WriteStartMap(0);
        attestation.WriteEndMap();
        attestation.WriteTextString("authData");
        attestation.WriteByteString(authData);
        attestation.WriteEndMap();

        return new JsonObject
        {
            ["id"] = B64(CredentialId),
            ["rawId"] = B64(CredentialId),
            ["type"] = "public-key",
            ["response"] = new JsonObject
            {
                ["attestationObject"] = B64(attestation.Encode()),
                ["clientDataJSON"] = B64(clientData),
            },
            ["clientExtensionResults"] = new JsonObject(),
        };
    }

    /// <summary>The assertion response a browser would send for <c>navigator.credentials.get()</c>.</summary>
    public JsonObject Assert(string challenge, byte[] userHandle, uint signCount, bool corruptSignature = false)
    {
        var clientData = ClientData("webauthn.get", challenge, Origin);
        var authData = AuthenticatorData(flags: 0x01, signCount, includeCredential: false); // user present

        var signed = authData.Concat(SHA256.HashData(clientData)).ToArray();
        var signature = _key.SignData(signed, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        if (corruptSignature)
            signature[^1] ^= 0xFF;

        return new JsonObject
        {
            ["id"] = B64(CredentialId),
            ["rawId"] = B64(CredentialId),
            ["type"] = "public-key",
            ["response"] = new JsonObject
            {
                ["authenticatorData"] = B64(authData),
                ["clientDataJSON"] = B64(clientData),
                ["signature"] = B64(signature),
                ["userHandle"] = B64(userHandle),
            },
            ["clientExtensionResults"] = new JsonObject(),
        };
    }

    public void Dispose() => _key.Dispose();

    private static string B64(byte[] bytes) => Base64Url.EncodeToString(bytes);

    private static byte[] ClientData(string type, string challenge, string origin) =>
        Encoding.UTF8.GetBytes(new JsonObject
        {
            ["type"] = type,
            ["challenge"] = challenge,
            ["origin"] = origin,
            ["crossOrigin"] = false,
        }.ToJsonString());

    private byte[] AuthenticatorData(byte flags, uint signCount, bool includeCredential)
    {
        var data = new List<byte>();
        data.AddRange(SHA256.HashData(Encoding.UTF8.GetBytes(RpId)));
        data.Add(flags);
        data.AddRange([(byte)(signCount >> 24), (byte)(signCount >> 16), (byte)(signCount >> 8), (byte)signCount]);
        if (includeCredential)
        {
            data.AddRange(new byte[16]); // AAGUID: none
            data.AddRange([(byte)(CredentialId.Length >> 8), (byte)CredentialId.Length]);
            data.AddRange(CredentialId);
            data.AddRange(CoseKey());
        }
        return [.. data];
    }

    /// <summary>The public key as a COSE_Key (EC2, P-256, ES256).</summary>
    private byte[] CoseKey()
    {
        var parameters = _key.ExportParameters(includePrivateParameters: false);
        var cose = new CborWriter(CborConformanceMode.Ctap2Canonical);
        cose.WriteStartMap(5);
        cose.WriteInt32(1); cose.WriteInt32(2);      // kty: EC2
        cose.WriteInt32(3); cose.WriteInt32(-7);     // alg: ES256
        cose.WriteInt32(-1); cose.WriteInt32(1);     // crv: P-256
        cose.WriteInt32(-2); cose.WriteByteString(parameters.Q.X!);
        cose.WriteInt32(-3); cose.WriteByteString(parameters.Q.Y!);
        cose.WriteEndMap();
        return cose.Encode();
    }
}
