using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Runtime.Versioning;

return Enrollment.Run(args);

static class Enrollment
{
    const string ClientAuth = "1.3.6.1.5.5.7.3.2", CodeSigning = "1.3.6.1.5.5.7.3.3";
    public static int Run(string[] args)
    {
        try
        {
            if (!OperatingSystem.IsWindows()) throw new InvalidOperationException("Windows requis");
            if (args.Length == 5 && args[0] == "create") Create(args[1], args[2], args[3], args[4]);
            else if (args.Length == 7 && args[0] == "accept") Accept(args[1], args[2], args[3], args[4], args[5], args[6]);
            else if (args.Length == 5 && args[0] == "probe") Probe(args[1], args[2], args[3], args[4]);
            else throw new ArgumentException("Usage : create <organization> <clientId> <keyName> <csr.der> | accept <organization> <clientId> <keyName> <csr.der> <cert.der> <root-sha256> | probe <organization> <clientId> <cert-sha256> <root-sha256>");
            return 0;
        }
        catch (Exception e) { Console.Error.WriteLine($"Enrôlement refusé : {e.Message}"); return 1; }
    }
    static string Identity(string org, string id)
    {
        static bool Valid(string s) => s.Length is >= 1 and <= 64 && s.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
        if (!Valid(org) || !Valid(id)) throw new ArgumentException("Identifiants invalides");
        return $"urn:kermaria:update:LAB_ONLY:{org}:{id}";
    }
    static string KeyName(string name)
    {
        if (!name.StartsWith("KermariaUpdate-LAB-", StringComparison.Ordinal) || name.Length > 100 || !name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_')) throw new ArgumentException("Nom de clé invalide");
        return name;
    }
    static void ValidateHash(string hash)
    {
        if (hash.Length != 64 || !hash.All(Uri.IsHexDigit)) throw new ArgumentException("Empreinte SHA-256 requise");
    }
    [SupportedOSPlatform("windows")]
    static void Create(string org, string id, string name, string path)
    {
        var uri = Identity(org, id); KeyName(name);
        // CreateNew avoids replacing a previous request. Failed writes retain the key for explicit recovery.
        using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        using var key = CngKey.Create(CngAlgorithm.ECDsaP256, name, new CngKeyCreationParameters {
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
            KeyCreationOptions = CngKeyCreationOptions.MachineKey,
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.Signing
        });
        using var ecdsa = new ECDsaCng(key);
        var req = new CertificateRequest("CN=Kermaria Update LAB_ONLY", ecdsa, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder(); san.AddUri(new Uri(uri)); req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(ClientAuth) }, false));
        output.Write(req.CreateSigningRequest()); output.Flush(true);
        Console.WriteLine("CSR DER signé créé ; transmettre à la CA autorisée. Clé machine conservée localement.");
    }
    [SupportedOSPlatform("windows")]
    static void Accept(string org, string id, string name, string csrPath, string certPath, string rootHash)
    {
        string uri = Identity(org, id); KeyName(name);
        ValidateHash(rootHash);
        byte[] csr = ReadBounded(csrPath), raw = ReadBounded(certPath);
        var request = CertificateRequest.LoadSigningRequest(csr, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        ValidateExtensions(request.CertificateExtensions, uri);
        using var key = CngKey.Open(name, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.MachineKey);
        if (key.ExportPolicy != CngExportPolicies.None || key.Algorithm != CngAlgorithm.ECDsaP256 || !key.IsMachineKey) throw new InvalidDataException("Clé machine CNG non conforme");
        using var ecdsa = new ECDsaCng(key);
        byte[] publicKey = ecdsa.ExportSubjectPublicKeyInfo();
        if (!request.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(publicKey)) throw new InvalidDataException("Clé du CSR différente");
        using var cert = X509CertificateLoader.LoadCertificate(raw);
        ValidateCertificate(cert, uri, publicKey);
        using var chain = new X509Chain();
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ClientAuth));
        chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(5);
        if (!chain.Build(cert)) throw new InvalidDataException("Chaîne ou révocation invalide ou indisponible");
        if (!string.Equals(chain.ChainElements[^1].Certificate.GetCertHashString(HashAlgorithmName.SHA256), rootHash, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Racine différente de la CA autorisée");
        using var bound = cert.CopyWithPrivateKey(ecdsa);
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine); store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
        string hash = cert.GetCertHashString(HashAlgorithmName.SHA256);
        var existing = store.Certificates.Find(X509FindType.FindByThumbprint, cert.Thumbprint, false);
        if (existing.Count != 0) throw new InvalidDataException("Certificat déjà présent ; vérifier manuellement avant reprise");
        store.Add(bound);
        Console.WriteLine(JsonSerializer.Serialize(new { mode = "LAB_ONLY", organization = org, clientId = id, clientCertificateSha256 = hash, certificateStore = "LocalMachine/My", rootCertificateSha256 = rootHash.ToUpperInvariant(), keyName = name }, new JsonSerializerOptions { WriteIndented = true }));
    }
    [SupportedOSPlatform("windows")]
    static void Probe(string org, string id, string certificateHash, string rootHash)
    {
        string uri = Identity(org, id); ValidateHash(certificateHash); ValidateHash(rootHash);
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var matches = store.Certificates.Cast<X509Certificate2>().Where(c =>
            string.Equals(c.GetCertHashString(HashAlgorithmName.SHA256), certificateHash, StringComparison.OrdinalIgnoreCase)).ToArray();
        if (matches.Length != 1) throw new InvalidDataException("Certificat client absent ou ambigu");
        using var certificate = matches[0];
        ValidateCertificate(certificate, uri, certificate.PublicKey.ExportSubjectPublicKeyInfo());
        if (certificate.NotBefore.ToUniversalTime() > DateTime.UtcNow || certificate.NotAfter.ToUniversalTime() <= DateTime.UtcNow)
            throw new InvalidDataException("Certificat client expiré ou non encore valide");
        using var key = certificate.GetECDsaPrivateKey() as ECDsaCng;
        if (key is null || !key.Key.IsMachineKey || key.Key.ExportPolicy != CngExportPolicies.None ||
            key.Key.Algorithm != CngAlgorithm.ECDsaP256)
            throw new InvalidDataException("Clé machine CNG absente, inaccessible ou exportable");
        ProvePossession(certificate, key);
        using var chain = new X509Chain();
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ClientAuth));
        chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(5);
        if (!chain.Build(certificate) || chain.ChainElements.Count < 2 ||
            !string.Equals(chain.ChainElements[^1].Certificate.GetCertHashString(HashAlgorithmName.SHA256), rootHash, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Chaîne, révocation ou racine invalide ou indisponible");
        Console.WriteLine(JsonSerializer.Serialize(new {
            mode = "LAB_ONLY", organization = org, clientId = id,
            clientCertificateSha256 = certificateHash.ToUpperInvariant(),
            accountSid = System.Security.Principal.WindowsIdentity.GetCurrent().User?.Value,
            privateKeyAccessible = true, chainAndRevocationValid = true
        }));
    }
    internal static void ProvePossession(X509Certificate2 certificate, ECDsa key)
    {
        byte[] challenge = RandomNumberGenerator.GetBytes(32);
        byte[] signature = key.SignData(challenge, HashAlgorithmName.SHA256);
        using var publicKey = certificate.GetECDsaPublicKey();
        if (publicKey is null || !publicKey.VerifyData(challenge, signature, HashAlgorithmName.SHA256))
            throw new InvalidDataException("Preuve de possession de clé refusée");
    }
    static byte[] ReadBounded(string path)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is <= 0 or > 65536) throw new InvalidDataException("Fichier DER de taille invalide");
        byte[] bytes = new byte[(int)file.Length]; file.ReadExactly(bytes); return bytes;
    }
    internal static void ValidateCertificate(X509Certificate2 cert, string uri, byte[] key)
    {
        if (!cert.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(key)) throw new InvalidDataException("Clé publique du certificat différente du CSR");
        ValidateExtensions(cert.Extensions, uri);
        var basic = cert.Extensions.OfType<X509BasicConstraintsExtension>().ToArray();
        if (basic.Length > 1 || basic.Any(b => b.CertificateAuthority)) throw new InvalidDataException("Certificat de CA refusé");
        var usage = cert.Extensions.OfType<X509KeyUsageExtension>().ToArray();
        if (usage.Length > 1 || usage.Any(u => (u.KeyUsages & X509KeyUsageFlags.DigitalSignature) == 0)) throw new InvalidDataException("Usage de clé incompatible");
    }
    internal static void ValidateExtensions(IEnumerable<X509Extension> extensions, string uri)
    {
        var list = extensions.ToArray();
        var eku = list.Where(x => x.Oid?.Value == "2.5.29.37").ToArray();
        if (eku.Length != 1) throw new InvalidDataException("EKU client unique requis");
        var usages = new X509EnhancedKeyUsageExtension(eku[0], eku[0].Critical).EnhancedKeyUsages.Cast<Oid>().Select(o => o.Value).ToArray();
        if (usages.Length != 1 || usages[0] != ClientAuth) throw new InvalidDataException("EKU Client Authentication unique requis");
        var sans = list.Where(x => x.Oid?.Value == "2.5.29.17").ToArray();
        if (sans.Length != 1) throw new InvalidDataException("SAN unique requis");
        var reader = new AsnReader(sans[0].RawData, AsnEncodingRules.DER); var seq = reader.ReadSequence(); var uris = new List<string>();
        while (seq.HasData) { var tag = seq.PeekTag(); if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 6))) uris.Add(seq.ReadCharacterString(UniversalTagNumber.IA5String, new Asn1Tag(TagClass.ContextSpecific, 6))); else seq.ReadEncodedValue(); }
        reader.ThrowIfNotEmpty();
        if (uris.Count != 1 || uris[0] != uri) throw new InvalidDataException("SAN URI différent ou ambigu");
    }
}
