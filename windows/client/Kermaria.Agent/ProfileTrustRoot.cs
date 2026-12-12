using System.Security.Cryptography.X509Certificates;
using Kermaria.ServiceProtocol;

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
        return LoadPublicAuthority(profile.TrustedRootDerBase64, expected);
    }

    internal static X509Certificate2? LoadClientIssuer(L3ActiveProfile profile)
    {
        if (profile.ClientCertificateAuthority is not { } client) return null;
        if (profile.ClientSha256 is not { Length: 64 } || !profile.ClientSha256.All(Uri.IsHexDigit) ||
            client.IssuerSha256 is not { Length: 64 } || !client.IssuerSha256.All(Uri.IsHexDigit) ||
            string.Equals(client.IssuerSha256, profile.RootSha256, StringComparison.OrdinalIgnoreCase) ||
            !CommercialProfileImportInput.ValidCrlUrl(client.RevocationListUrl) ||
            profile.Authentication is not ("DirectoryPassword" or "CommercialCertificate") ||
            profile.Protocol != VpnProtocols.Kermaria || profile.LabAuthorization is not null ||
            profile.NetworkAccessEndpoint is not null || profile.WindowsAuthenticationEndpoint is not null)
            throw new InvalidDataException("Autorité cliente non liée au profil commercial TLS");
        if (profile.WssEndpoint is not null) _ = WssDataTransport.ProfileEndpoint(profile);
        return LoadClientIssuer(client);
    }

    internal static X509Certificate2 LoadClientIssuer(ProfileClientAuthority client)
    {
        var issuer = LoadPublicAuthority(client.IssuerDerBase64, Convert.FromHexString(client.IssuerSha256));
        if (issuer.NotBefore.ToUniversalTime() <= DateTime.UtcNow && issuer.NotAfter.ToUniversalTime() > DateTime.UtcNow)
            return issuer;
        issuer.Dispose();
        throw new InvalidDataException("Période de validité de l’autorité cliente incorrecte");
    }

    private static X509Certificate2 LoadPublicAuthority(string derBase64, byte[] expected)
    {
        PilotProfilesLab.ValidatePublicCertificate(derBase64, expected);
        var certificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(derBase64));
        if (!certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(x => x.CertificateAuthority))
        {
            certificate.Dispose();
            throw new InvalidDataException("Certificat CA invalide");
        }
        return certificate;
    }
}
