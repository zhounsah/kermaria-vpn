using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

// Ne remplace pas la validation de chaîne mTLS, requise avant cet appel.
public static class UpdateMachineIdentity
{
    public static string? Resolve(X509Certificate2 certificate, UpdateEnrollmentEntry[] entries, DateTimeOffset now)
    {
        var thumbprint = Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));
        var matches = entries.Where(e => e.CertificateSha256 == thumbprint).ToArray();
        if (matches.Length != 1 || matches[0].State != "approved" || matches[0].NotAfter <= now ||
            !LabSettings.ValidId(matches[0].ClientId) ||
            entries.Count(e => e.ClientId == matches[0].ClientId && e.State == "approved") != 1) return null;
        return matches[0].ClientId;
    }
}
