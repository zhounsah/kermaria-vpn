using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Agent;

internal static class ProfileTrustRoot
{
    // Public DER belongs to this profile only. This does not modify a system store.
    internal static X509Certificate2 Load(L3ActiveProfile profile)
    {
        if (profile.RootSha256 is not { Length: 64 } || !profile.RootSha256.All(Uri.IsHexDigit))
            throw new InvalidDataException("Empreinte CA invalide");
        var expected = Convert.FromHexString(profile.RootSha256);
        if (profile.TrustedRootDerBase64 is null)
            return LabServiceCertificates.Find(StoreName.Root, expected, false);
        // This existing validator requires canonical Base64, bounded single public
        // DER, exact SHA-256 and no private key. It never imports a trust anchor.
        PilotProfilesLab.ValidatePublicCertificate(profile.TrustedRootDerBase64, expected);
        var certificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(profile.TrustedRootDerBase64));
        if (!certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(x => x.CertificateAuthority))
        {
            certificate.Dispose();
            throw new InvalidDataException("Certificat CA invalide");
        }
        return certificate;
    }
}
