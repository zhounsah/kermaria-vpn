using System.Reflection;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

internal static class ServerCertificateRequestTests
{
    internal static void Run()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        string keyName = "Kermaria-ServerCertificateFixture-" + Guid.NewGuid().ToString("N");
        using var key = CngKey.Create(CngAlgorithm.ECDsaP256, keyName, new CngKeyCreationParameters
        {
            ExportPolicy = CngExportPolicies.None, KeyUsage = CngKeyUsages.Signing
        });
        try { Verify(key); }
        finally { key.Delete(); }
        if (CngKey.Exists(keyName)) throw new InvalidOperationException("Test key was not removed");
    }

    [SupportedOSPlatform("windows")]
    private static void Verify(CngKey key)
    {
        using var signer = new ECDsaCng(key);
        const BindingFlags flags = BindingFlags.Static | BindingFlags.NonPublic;
        var create = typeof(CommercialCertificateSelectionApi).GetMethod("NewServerCertificateSigningRequest", flags)!;
        var matches = typeof(CommercialCertificateSelectionApi).GetMethod("MatchesIssuedServerCertificate", flags)!;
        CertificateRequest Request(string name, ECDsa key) => (CertificateRequest)create.Invoke(null, [name, key])!;
        var request = Request("VPN.Example.Test", signer);
        var decoded = CertificateRequest.LoadSigningRequestPem(request.CreateSigningRequestPem(), HashAlgorithmName.SHA256,
            CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        string name = "vpn.example.test";
        var san = decoded.CertificateExtensions.Single(extension => extension.Oid?.Value == "2.5.29.17");
        var alternativeNames = new X509SubjectAlternativeNameExtension(san.RawData);
        if (key.ExportPolicy != CngExportPolicies.None || !alternativeNames.EnumerateDnsNames().SequenceEqual([name]))
            throw new InvalidOperationException("The request did not contain the exact DNS SAN or used an exportable key");
        foreach (string invalid in new[] { "*.example.test", "https://example.test", "192.0.2.1", "-vpn.example.test" })
        {
            try { _ = Request(invalid, signer); }
            catch (TargetInvocationException error) when (error.InnerException is ArgumentException) { continue; }
            throw new InvalidOperationException("A non-DNS certificate request was accepted");
        }

        using var issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var issuerRequest = new CertificateRequest("CN=Fixture certificate authority", issuerKey, HashAlgorithmName.SHA256);
        issuerRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        issuerRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        var now = DateTimeOffset.UtcNow;
        using var issuer = issuerRequest.CreateSelfSigned(now.AddMinutes(-10), now.AddDays(1));
        using var issued = request.Create(issuer, now.AddMinutes(-1), now.AddHours(1), [1]);
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrongKey = Request(name, otherKey).Create(issuer, now.AddMinutes(-1), now.AddHours(1), [2]);
        using var wrongName = Request("other.example.test", signer).Create(issuer, now.AddMinutes(-1), now.AddHours(1), [3]);
        var futureRequest = Request(name, signer);
        using var future = futureRequest.Create(issuer, now.AddMinutes(30), now.AddHours(1), [4]);
        bool Accepts(X509Certificate2 certificate) => matches.Invoke(null, [certificate, name, decoded.PublicKey]) is true;
        if (!Accepts(issued) || Accepts(wrongKey) || Accepts(wrongName) || Accepts(future) || Accepts(issuer))
            throw new InvalidOperationException("Issued certificate validation failed to bind DNS name, lifetime, usage and key");

        using var associated = issued.CopyWithPrivateKey(signer);
        using var signingKey = associated.GetECDsaPrivateKey();
        using var publicKey = issued.GetECDsaPublicKey();
        byte[] challenge = [1, 2, 3];
        if (signingKey is not ECDsaCng cng || cng.Key.KeyName != key.KeyName || key.IsMachineKey ||
            !publicKey!.VerifyData(challenge, signingKey.SignData(challenge, HashAlgorithmName.SHA256), HashAlgorithmName.SHA256))
            throw new InvalidOperationException("The issued certificate did not retain a usable CNG signing key");
        Console.WriteLine("PASS exact DNS CSR and certificate association with a non-exportable Windows CNG key in the test user scope");
    }
}
