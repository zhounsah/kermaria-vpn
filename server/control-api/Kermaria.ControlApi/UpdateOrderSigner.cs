using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

// Local signing primitive only: no network registration or delivery is enabled here.
internal interface IUpdateOrderSigner : IDisposable
{
    SignedUpdateCatalog Sign(UpdateCatalog catalog, UpdateRollout rollout, string client, long installedSequence,
        long orderSequence, Guid deploymentId, Uri packageUri, DateTimeOffset now, DateTimeOffset expiresAt);
}

internal sealed class UpdateOrderSigner : IUpdateOrderSigner
{
    private readonly X509Certificate2 certificate;
    private readonly ECDsa key;
    private UpdateOrderSigner(X509Certificate2 certificate, ECDsa key) { this.certificate = certificate; this.key = key; }
    internal ECDsa RenewalKey => key;
    internal DateTimeOffset RenewalSignerExpiresAt => certificate.NotAfter.ToUniversalTime();

    internal static UpdateOrderSigner Open(string certificateSha256, ECDsa configuredPublicKey, DateTimeOffset now)
    {
        if (!UpdateStore.ValidSigner(certificateSha256)) throw new InvalidDataException("Empreinte de certificat d'ordre invalide.");
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var certificates = store.Certificates;
        try
        {
            var matches = certificates.Cast<X509Certificate2>().Where(c =>
                CryptographicOperations.FixedTimeEquals(SHA256.HashData(c.RawData), Convert.FromHexString(certificateSha256))).ToArray();
            if (matches.Length != 1) throw new InvalidDataException("Certificat d'ordre absent ou ambigu.");
            var selected = matches[0];
            var signer = Validate(selected, configuredPublicKey, now);
            foreach (var cert in certificates.Cast<X509Certificate2>()) if (!ReferenceEquals(cert, selected)) cert.Dispose();
            return new UpdateOrderSigner(selected, signer);
        }
        catch { foreach (var cert in certificates.Cast<X509Certificate2>()) cert.Dispose(); throw; }
    }

    [SupportedOSPlatform("windows")]
    internal static ECDsa Validate(X509Certificate2 certificate, ECDsa configuredPublicKey, DateTimeOffset now)
    {
        if (!certificate.HasPrivateKey || now < certificate.NotBefore.ToUniversalTime() || now >= certificate.NotAfter.ToUniversalTime() ||
            certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority))
            throw new InvalidDataException("Certificat d'ordre invalide.");
        var key = certificate.GetECDsaPrivateKey() ?? throw new InvalidDataException("Clé ECDSA absente.");
        try
        {
            CheckPublicKey(key, configuredPublicKey);
            if (key is not ECDsaCng cng || !cng.Key.IsMachineKey || cng.Key.ExportPolicy != CngExportPolicies.None)
                throw new InvalidDataException("Clé machine non exportable ou clé publique attendue absente.");
            return key;
        }
        catch { key.Dispose(); throw; }
    }

    internal static void CheckPublicKey(ECDsa candidate, ECDsa expected)
    {
        if (candidate.KeySize != 256 || candidate.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7" ||
            !CryptographicOperations.FixedTimeEquals(candidate.ExportSubjectPublicKeyInfo(), expected.ExportSubjectPublicKeyInfo()))
            throw new InvalidDataException("Clé publique d'ordre différente ou invalide.");
    }

    public SignedUpdateCatalog Sign(UpdateCatalog catalog, UpdateRollout rollout, string client, long installedSequence,
        long orderSequence, Guid deploymentId, Uri packageUri, DateTimeOffset now, DateTimeOffset expiresAt)
    {
        if (now < certificate.NotBefore.ToUniversalTime() || now >= certificate.NotAfter.ToUniversalTime())
            throw new InvalidDataException("Certificat d'ordre expiré.");
        return UpdateAuthority.CreateDeployment(catalog, rollout, client, installedSequence, orderSequence, deploymentId, packageUri, now, expiresAt, key);
    }
    public void Dispose() { key.Dispose(); certificate.Dispose(); }
}
