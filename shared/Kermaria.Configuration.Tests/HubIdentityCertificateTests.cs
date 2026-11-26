using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Formats.Asn1;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;

static class HubIdentityCertificateTests
{
    public static void Run(ConfigurationStore store, string root, Action<bool> check, Action<Action> reject)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=fixture", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        using var leaf = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        byte[] der = leaf.Export(X509ContentType.Cert);
        string encoded = Convert.ToBase64String(der), hash = Convert.ToHexString(SHA256.HashData(der));
        var user = new HubIdentityUser("fixture", "customer", "branch", "Fixture", hash, [], true);
        var legacy = new HubIdentitySnapshot(1, 0, [], [user]);
        var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
        byte[] oldJson = JsonSerializer.SerializeToUtf8Bytes(legacy, options);
        check(!Encoding.UTF8.GetString(oldJson).Contains("certificateDerBase64"));
        check(HubIdentityDirectory.Parse(oldJson).Users[0].CertificateDerBase64 is null);
        var identities = new HubIdentityDirectory(root);
        var saved = identities.Commit(legacy with { Users = [user with { CertificateDerBase64 = encoded }] }, 0, "fixture", "certificate import", store);
        check(saved.Users[0].CertificateDerBase64 == encoded && identities.Read().Users[0].CertificateDerBase64 == encoded);
        check(HubIdentityDirectory.Parse(JsonSerializer.SerializeToUtf8Bytes(saved, options)).Users[0].CertificateDerBase64 == encoded);
        var updated = identities.Commit(saved with { Users = [saved.Users[0] with { DisplayName = "Updated" }] }, 1, "fixture", "update", store);
        check(identities.Read().Users[0].CertificateDerBase64 == encoded && updated.Revision == 2);

        void Invalid(string value, string? fingerprint = null) => reject(() => HubIdentityDirectory.Validate(
            legacy with { Users = [user with { CertificateDerBase64 = value, CertificateSha256 = fingerprint ?? hash }] }, store.Read()));
        Invalid(""); Invalid(new string('A', 10925)); Invalid("not-base64"); Invalid(encoded + "\n");
        byte[] boundary = CreateSizedCertificate(key, 8192);
        byte[] oversized = CreateSizedCertificate(key, 8193);
        string boundaryBase64 = Convert.ToBase64String(boundary), oversizedBase64 = Convert.ToBase64String(oversized);
        check(boundaryBase64.Length == 10924 && oversizedBase64.Length == 10924);
        HubIdentityDirectory.Validate(legacy with { Users = [user with { CertificateDerBase64 = boundaryBase64, CertificateSha256 = Convert.ToHexString(SHA256.HashData(boundary)) }] }, store.Read());
        check(true);
        try
        {
            HubIdentityDirectory.Validate(legacy with { Users = [user with { CertificateDerBase64 = oversizedBase64, CertificateSha256 = Convert.ToHexString(SHA256.HashData(oversized)) }] }, store.Read());
            throw new Exception("Oversized certificate accepted");
        }
        catch (InvalidDataException e) when (e.Message == "Invalid certificate size") { check(true); }
        Invalid(encoded, new string('0', 64));
        byte[] trailing = [.. der, 0];
        Invalid(Convert.ToBase64String(trailing), Convert.ToHexString(SHA256.HashData(trailing)));
        // A long-form length with a leading zero is valid BER but invalid DER.
        check(der[0] == 0x30 && der[1] == 0x82);
        byte[] nonDer = [0x30, 0x83, 0, .. der.AsSpan(2).ToArray()];
        Invalid(Convert.ToBase64String(nonDer), Convert.ToHexString(SHA256.HashData(nonDer)));
        Invalid(Convert.ToBase64String(leaf.Export(X509ContentType.Pkcs12)));
        var caRequest = new CertificateRequest("CN=fixture-ca", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        byte[] caDer = ca.Export(X509ContentType.Cert);
        Invalid(Convert.ToBase64String(caDer), Convert.ToHexString(SHA256.HashData(caDer)));
        reject(() => HubIdentityDirectory.Parse(JsonSerializer.SerializeToUtf8Bytes(legacy with { Users = [user with { CertificateDerBase64 = encoded, CertificateSha256 = new string('0', 64) }] }, options)));
    }

    private static byte[] CreateSizedCertificate(RSA key, int target)
    {
        int padding = target - 1000;
        for (int attempt = 0; attempt < 8; attempt++)
        {
            var request = new CertificateRequest("CN=size-fixture", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            var value = new AsnWriter(AsnEncodingRules.DER);
            value.WriteOctetString(new byte[padding]);
            request.CertificateExtensions.Add(new X509Extension("1.2.3.4.5", value.Encode(), false));
            using var certificate = request.Create(request.SubjectName, X509SignatureGenerator.CreateForRSA(key, RSASignaturePadding.Pkcs1),
                DateTimeOffset.Parse("2026-01-01T00:00:00Z"), DateTimeOffset.Parse("2027-01-01T00:00:00Z"), [1]);
            byte[] der = certificate.Export(X509ContentType.Cert);
            if (der.Length == target) return der;
            padding += target - der.Length;
        }
        throw new Exception("Could not construct certificate with requested DER length");
    }
}
