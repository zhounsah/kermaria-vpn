using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Kermaria.NetworkAccess;

// Local format and pin checks for the two Community recipe probes.
internal static class OpenVpnProvisioningInputs
{
    private const int PublicFileLimit = 4 * 1024 * 1024;
    private const int ExecutableLimit = 128 * 1024 * 1024;
    private const int LibraryLimit = 16 * 1024 * 1024;

    internal static void RequireLocal(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) ||
            new DriveInfo(Path.GetPathRoot(path)!).DriveType != DriveType.Fixed)
            throw new InvalidDataException("Chemin Windows local requis.");
        var chain = new Stack<string>();
        for (var item = new DirectoryInfo(Path.GetFullPath(path)); item is not null; item = item.Parent)
            chain.Push(item.FullName);
        foreach (var item in chain)
            if ((File.GetAttributes(item) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("Chemin redirigé.");
    }

    internal static CommunityWorkerPackage RequirePackage(CommunityWorkerPackage? package)
    {
        if (package is null || string.IsNullOrWhiteSpace(package.Executable) ||
            !string.Equals(Path.GetFileName(package.Executable), "openvpn.exe", StringComparison.OrdinalIgnoreCase) ||
            !ManagedNativeContract.Hash(package.ImageSha256) || !ManagedNativeContract.Hash(package.OpensslCryptoSha256) ||
            !ManagedNativeContract.Hash(package.OpensslTlsSha256) || !ManagedNativeContract.Hash(package.Pkcs11Sha256) ||
            !ManagedNativeContract.Hash(package.VcRuntimeSha256))
            throw new InvalidDataException("Paquet Community ou épingles incomplets.");
        return package;
    }

    internal static CommunityWorkerPublicFile RequirePublicFile(CommunityWorkerPublicFile? file)
    {
        if (file is null || string.IsNullOrWhiteSpace(file.Path) || !ManagedNativeContract.Hash(file.Sha256) ||
            file.Path.Length > 1024 || file.Path.Any(c => c is < ' ' or > '~' or '\'' or '"'))
            throw new InvalidDataException("Référence publique Community incomplète.");
        return file;
    }

    internal static void VerifyPackagePins(CommunityWorkerPackage package)
    {
        VerifyImagePin(package.Executable, package.ImageSha256, ExecutableLimit);
        var directory = Path.GetDirectoryName(package.Executable)!;
        VerifyImagePin(Path.Combine(directory, "libcrypto-3-x64.dll"), package.OpensslCryptoSha256, LibraryLimit);
        VerifyImagePin(Path.Combine(directory, "libssl-3-x64.dll"), package.OpensslTlsSha256, LibraryLimit);
        VerifyImagePin(Path.Combine(directory, "libpkcs11-helper-1.dll"), package.Pkcs11Sha256, LibraryLimit);
        VerifyImagePin(Path.Combine(directory, "vcruntime140.dll"), package.VcRuntimeSha256, LibraryLimit);
    }

    private static void VerifyImagePin(string path, string pin, long limit)
    {
        using var stream = OpenBounded(path, limit);
        VerifyDigest(SHA256.HashData(stream), pin);
    }

    internal static void VerifyCertificateFile(CommunityWorkerPublicFile file) => VerifyPublicFile(file, false);
    internal static void VerifyCrlFile(CommunityWorkerPublicFile file) => VerifyPublicFile(file, true);

    private static void VerifyPublicFile(CommunityWorkerPublicFile file, bool crl)
    {
        using var stream = OpenBounded(file.Path, PublicFileLimit);
        var bytes = new byte[checked((int)stream.Length)];
        stream.ReadExactly(bytes);
        VerifyDigest(SHA256.HashData(bytes), file.Sha256);
        var pem = new UTF8Encoding(false, true).GetString(bytes).AsSpan().Trim();
        if (pem.IsEmpty) throw new InvalidDataException("Fichier PEM vide.");
        string label = crl ? "X509 CRL" : "CERTIFICATE";
        while (!pem.IsEmpty)
        {
            if (!PemEncoding.TryFind(pem, out var fields) || fields.Location.Start.GetOffset(pem.Length) != 0 ||
                !pem[fields.Label].SequenceEqual(label))
                throw new InvalidDataException("Bloc PEM Community incomplet ou inattendu.");
            var der = Convert.FromBase64String(pem[fields.Base64Data].ToString());
            try
            {
                var sequence = new AsnReader(der, AsnEncodingRules.DER);
                _ = sequence.ReadSequence();
                sequence.ThrowIfNotEmpty();
            }
            catch (AsnContentException error)
            {
                throw new InvalidDataException("Bloc DER Community incomplet ou inattendu.", error);
            }
            if (crl)
                _ = CertificateRevocationListBuilder.Load(der, out _);
            else
                using (X509CertificateLoader.LoadCertificate(der)) { }
            pem = pem[fields.Location.End..].TrimStart();
        }
    }

    private static FileStream OpenBounded(string path, long limit)
    {
        RequireLocal(path);
        var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length > 0 && stream.Length <= limit) return stream;
        stream.Dispose();
        throw new InvalidDataException("Fichier Community vide ou hors limites.");
    }

    private static void VerifyDigest(byte[] digest, string pin)
    {
        if (!ManagedNativeContract.Hash(pin) ||
            !CryptographicOperations.FixedTimeEquals(digest, Convert.FromHexString(pin)))
            throw new InvalidDataException("Empreinte de fichier Community divergente.");
    }
}
