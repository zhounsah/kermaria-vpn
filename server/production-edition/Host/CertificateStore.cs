using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.ServerProduction;

internal static class CertificateStore
{
    internal static X509Certificate2 Open(string sha256)
    {
        if (!OperatingSystem.IsWindows() || !IngressConfiguration.Digest(sha256)) throw new InvalidDataException("Invalid certificate reference");
        var expected = Convert.FromHexString(sha256);
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var certificates = store.Certificates;
        X509Certificate2? selected = null;
        bool success = false;
        try
        {
            foreach (var cert in certificates)
            {
                if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(cert.RawData), expected)) continue;
                if (selected is not null) throw new InvalidDataException("Ambiguous certificate");
                selected = cert;
            }
            if (selected is null || !selected.HasPrivateKey) throw new InvalidDataException("Certificate identity unavailable");
            success = true;
            return selected;
        }
        finally
        {
            foreach (var cert in certificates)
                if (!success || !ReferenceEquals(cert, selected)) cert.Dispose();
        }
    }
}
