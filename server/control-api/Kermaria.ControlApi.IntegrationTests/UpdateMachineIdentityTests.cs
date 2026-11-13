using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

public static class UpdateMachineIdentityTests
{
    public static void Run()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=fixture", key, HashAlgorithmName.SHA256);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        var hash = Convert.ToHexStringLower(SHA256.HashData(cert.RawData));
        var now = DateTimeOffset.UtcNow;
        var approved = new UpdateEnrollmentEntry("org-lab", "client-a", Guid.NewGuid(), "approved", Convert.ToHexStringLower(SHA256.HashData(cert.PublicKey.ExportSubjectPublicKeyInfo())), hash, now.AddHours(1), now);
        if (UpdateMachineIdentity.Resolve(cert, [approved], now) != "client-a" ||
            UpdateMachineIdentity.Resolve(cert, [], now) is not null ||
            UpdateMachineIdentity.Resolve(cert, [approved with { State = "requested" }], now) is not null ||
            UpdateMachineIdentity.Resolve(cert, [approved with { State = "revoked" }], now) is not null ||
            UpdateMachineIdentity.Resolve(cert, [approved with { NotAfter = now }], now) is not null ||
            UpdateMachineIdentity.Resolve(cert, [approved, approved with { ClientId = "client-b" }], now) is not null ||
            UpdateMachineIdentity.Resolve(cert, [approved, approved with { CertificateSha256 = new string('a',64) }], now) is not null)
            throw new InvalidOperationException("Liaison machine ambiguë ou non appliquée acceptée.");
        Console.WriteLine("Liaison identité machine : tests locaux OK (sans mTLS).");
    }
}
