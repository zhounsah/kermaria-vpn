using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Kermaria.Crl;

public sealed class PublicationCheckpoint(string path)
{
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string,object> Gates=new(StringComparer.OrdinalIgnoreCase);
    public string Path { get; } = path;
    private sealed record State(string IssuerSha256, string Number, string Sha256);

    public void Accept(byte[] crl, string issuerSha256)
    {
        lock(Gates.GetOrAdd(System.IO.Path.GetFullPath(Path),_=>new object()))AcceptLocked(crl,issuerSha256);
    }
    private void AcceptLocked(byte[] crl,string issuerSha256)
    {
        CertificateRevocationListBuilder.Load(crl, out BigInteger number);
        if (number <= BigInteger.Zero) throw new CryptographicException("Numéro CRL absent ou invalide.");
        string issuer = Convert.ToHexString(Convert.FromHexString(issuerSha256));
        if (issuer.Length != 64) throw new CryptographicException("Empreinte invalide.");
        string hash = Convert.ToHexString(SHA256.HashData(crl));
        using var gate = new FileStream(Path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        if (File.Exists(Path))
        {
            byte[] bytes = File.ReadAllBytes(Path);
            if (bytes.Length is 0 or > 4096) throw new CryptographicException("Checkpoint invalide.");
            var previous = JsonSerializer.Deserialize<State>(bytes) ?? throw new CryptographicException("Checkpoint invalide.");
            if (previous.IssuerSha256 != issuer || !BigInteger.TryParse(previous.Number, out var oldNumber) || oldNumber <= BigInteger.Zero || number < oldNumber || (number == oldNumber && previous.Sha256 != hash)) throw new CryptographicException("CRL antérieure ou incohérente.");
            if (number == oldNumber) return;
        }
        byte[] data = JsonSerializer.SerializeToUtf8Bytes(new State(issuer, number.ToString(System.Globalization.CultureInfo.InvariantCulture), hash));
        string temp = Path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { file.Write(data); file.Flush(true); }
            File.Move(temp, Path, true);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }
}
