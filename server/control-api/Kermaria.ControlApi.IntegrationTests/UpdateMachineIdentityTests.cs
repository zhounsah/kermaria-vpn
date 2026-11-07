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
        var applied = new EnrollmentEntry("client-a", "hub-a", 1, "applied", 1, DateTimeOffset.UtcNow, hash);
        if (UpdateMachineIdentity.CurrentAuthorizationAvailable() || UpdateMachineIdentity.Resolve(cert, [applied]) != "client-a" ||
            UpdateMachineIdentity.Resolve(cert, []) is not null ||
            UpdateMachineIdentity.Resolve(cert, [applied with { State = "requested" }]) is not null ||
            UpdateMachineIdentity.Resolve(cert, [applied, applied with { ClientId = "client-b" }]) is not null ||
            UpdateMachineIdentity.Resolve(cert, [applied, applied with { CertificateThumbprint = new string('a',64) }]) is not null)
            throw new InvalidOperationException("Liaison machine ambiguë ou non appliquée acceptée.");
        Console.WriteLine("Liaison identité machine : tests locaux OK (sans mTLS).");
    }
}
