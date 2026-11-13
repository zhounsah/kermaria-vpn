using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Kermaria.Crl;

namespace Kermaria.Pki;

internal static class Bootstrap
{
    internal static void Accept(Options o)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("CNG Windows requis.");
        string keyName = o.Required("key-name");
        string certPath = o.Required("certificate");
        string issuerPath = o.Required("issuer");
        string pin = o.Required("issuer-sha256").ToUpperInvariant();
        string url = o.Required("crl-url");
        string crlState = o.Required("crl-state");
        string kind = o.Required("kind"); o.Complete();
        if (kind is not ("client" or "server" or "server-quic-export")) throw new ArgumentException("Profil certificat invalide.");
        byte[] issuerBytes = File.ReadAllBytes(issuerPath);
        using var cert = ReadPublicCertificate(certPath);
        if (cert.HasPrivateKey || cert.Extensions.OfType<X509BasicConstraintsExtension>().Any(x => x.CertificateAuthority)) throw new CryptographicException("Certificat terminal invalide.");
        string eku = kind == "client" ? "1.3.6.1.5.5.7.3.2" : "1.3.6.1.5.5.7.3.1";
        if (!cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any(x => x.EnhancedKeyUsages.Cast<Oid>().Any(y => y.Value == eku))) throw new CryptographicException("Usage étendu absent.");
        using var key = CngKey.Open(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.MachineKey);
        CngExportPolicies expectedExport = kind == "server-quic-export" ? CngExportPolicies.AllowExport | CngExportPolicies.AllowPlaintextExport : CngExportPolicies.None;
        if (key.ExportPolicy != expectedExport || key.Algorithm != CngAlgorithm.ECDsaP256) throw new CryptographicException("Clé machine non conforme au profil demandé.");
        using var privateKey = new ECDsaCng(key);
        using var publicKey = cert.GetECDsaPublicKey() ?? throw new CryptographicException("Clé publique EC requise.");
        if (!CryptographicOperations.FixedTimeEquals(privateKey.ExportSubjectPublicKeyInfo(), publicKey.ExportSubjectPublicKeyInfo())) throw new CryptographicException("Certificat sans correspondance avec la clé machine.");
        FreshCrlVerifier.VerifyLeafAsync(cert, issuerBytes, pin, url, crlState, TimeSpan.FromSeconds(10)).GetAwaiter().GetResult();
        using var linked = cert.CopyWithPrivateKey(privateKey);
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
        var existing = store.Certificates.Find(X509FindType.FindByThumbprint, cert.Thumbprint, false);
        if (existing.Count != 0) throw new InvalidOperationException("Certificat déjà présent ; vérifier son association plutôt que le remplacer.");
        store.Add(linked);
        Console.WriteLine("Certificat associé à la clé machine et ajouté à LocalMachine/My après vérification CRL fraîche.");
    }

    internal static X509Certificate2 ReadPublicCertificate(string path)
    {
        byte[] bytes = File.ReadAllBytes(path);
        if (bytes.Length is 0 or > 131072) throw new CryptographicException("Taille de certificat invalide.");
        if (Encoding.ASCII.GetString(bytes.AsSpan(0, Math.Min(bytes.Length, 27))).StartsWith("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal))
            return X509Certificate2.CreateFromPem(Encoding.ASCII.GetString(bytes));
        return X509CertificateLoader.LoadCertificate(bytes);
    }
}
