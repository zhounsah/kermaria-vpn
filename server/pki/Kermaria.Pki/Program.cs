using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Kermaria.Crl;

namespace Kermaria.Pki;

internal static class Program
{
    private static int Main(string[] args)
    {
        try
        {
            if (args.Length == 0) throw new ArgumentException("Commande requise : init, configure, csr, issue, revoke, renew, selftest.");
            var options = Options.Parse(args.Skip(1).ToArray());
            switch (args[0])
            {
                case "init": InitializeAuthority(options); break;
                case "configure": Registry.Configure(options); break;
                case "csr": CreateCsr(options); break;
                case "server-csr": ServerKey.Create(options); break;
                case "bootstrap-accept": Bootstrap.Accept(options); break;
                case "issue": Registry.Issue(options); break;
                case "revoke": Registry.Revoke(options); break;
                case "renew": Registry.Renew(options); break;
                case "selftest": SelfTest(); break;
                case "verify-crl": VerifyPublicCrl(options); break;
                default: throw new ArgumentException("Commande indisponible : " + args[0]);
            }
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Échec : {ex.Message}");
            return 1;
        }
    }

    // This command is intentionally not run as part of the test suite.
    private static void VerifyPublicCrl(Options o)
    {
        string issuer=o.Required("issuer"),pin=o.Required("issuer-sha256"),crl=o.Required("crl");o.Complete();
        if(!Path.IsPathFullyQualified(issuer)||!Path.IsPathFullyQualified(crl))throw new ArgumentException("Chemins publics absolus requis.");
        var valid=CrlValidator.Read(new(crl,issuer,pin,1),DateTimeOffset.UtcNow);
        CertificateRevocationListBuilder.Load(valid.Bytes,out var number);
        Console.WriteLine(JsonSerializer.Serialize(new{issuerSha256=pin,crlSha256=Convert.ToHexString(SHA256.HashData(valid.Bytes)),thisUpdate=valid.ThisUpdate,nextUpdate=valid.NextUpdate,number=number.ToString(System.Globalization.CultureInfo.InvariantCulture)}));
    }

    // This command is intentionally not run as part of the test suite.
    private static void InitializeAuthority(Options o)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("CNG Windows requis.");
        string profile = o.Required("profile");
        string keyName = o.Required("key-name");
        string cn = o.Required("cn");
        string output = o.Required("out");
        string auditPath = o.Required("audit-out");
        string operationId = o.Required("operation-id");
        string daysText = o.Required("days");
        o.Complete();
        if (profile != "PREPRODUCTION_CANDIDATE") throw new ArgumentException("Profil PREPRODUCTION_CANDIDATE explicite requis.");
        ValidateCommonName(cn);
        if (!int.TryParse(daysText, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int days) || days is < 1 or > 3650)
            throw new ArgumentException("Durée de CA invalide (1 à 3650 jours).");
        if (!Path.IsPathFullyQualified(output) || !Path.IsPathFullyQualified(auditPath) || string.Equals(Path.GetFullPath(output), Path.GetFullPath(auditPath), StringComparison.OrdinalIgnoreCase) || !Guid.TryParseExact(operationId, "D", out var auditId) || auditId == Guid.Empty) throw new ArgumentException("Chemins absolus distincts et UUID d'opération requis.");
        if (CngKey.Exists(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.MachineKey))
            throw new InvalidOperationException("Clé machine déjà présente ; aucun remplacement.");
        var parameters = new CngKeyCreationParameters
        {
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
            KeyCreationOptions = CngKeyCreationOptions.MachineKey,
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.Signing
        };
        // Never overwrite an existing public artifact. If anything fails after creating
        // the key, retain all partial state for explicit inventory and recovery.
        using var audit = new FileStream(auditPath, FileMode.CreateNew, FileAccess.Write, FileShare.Read);
        Audit(audit, operationId, "init-start", keyName, null);
        using var file = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        try
        {
            using var key = CngKey.Create(CngAlgorithm.ECDsaP256, keyName, parameters);
            using var ecdsa = new ECDsaCng(key);
            var request = new CertificateRequest($"CN={cn}", ecdsa, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            var now = DateTimeOffset.UtcNow;
            using var ca = request.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(days));
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
            store.Add(ca);
            file.Write(ca.Export(X509ContentType.Cert));
            file.Flush(true);
            Audit(audit, operationId, "init-complete", keyName, Convert.ToHexString(SHA256.HashData(ca.RawData)));
            Console.WriteLine($"CA PREPRODUCTION_CANDIDATE créée dans LocalMachine/My ; SHA-256 public : {Convert.ToHexString(SHA256.HashData(ca.RawData))}");
        }
        catch (Exception ex)
        {
            try { Audit(audit, operationId, "init-incomplete", keyName, null); } catch (IOException) { }
            throw new InvalidOperationException("Initialisation incomplète : conserver et inventorier la clé, le magasin et la sortie avant toute reprise ; aucun nettoyage automatique.", ex);
        }
    }

    internal static void Audit(FileStream file, string operationId, string action, string target, string? publicSha256)
    {
        byte[] line = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { operationId, action, target, publicSha256, at = DateTimeOffset.UtcNow, actor = Environment.UserDomainName + "\\" + Environment.UserName }) + "\n");
        file.Write(line);
        file.Flush(true);
    }

    private static void ValidateCommonName(string cn)
    {
        if (string.IsNullOrWhiteSpace(cn) || cn.Length > 64 || cn.IndexOfAny([',', '=', '+', '"', '\\', '<', '>', ';', '\0']) >= 0)
            throw new ArgumentException("CN invalide.");
    }

    private static void CreateCsr(Options o)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("CNG Windows requis.");
        string name = o.Required("key-name");
        string output = o.Required("out");
        string cn = o.Required("cn");
        string? sanUri = o.Optional("san-uri");
        o.Complete();
        ValidateCommonName(cn);
        if (sanUri is not null) ClientIdentity.ValidateUri(sanUri);
        var p = new CngKeyCreationParameters
        {
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
            KeyCreationOptions = CngKeyCreationOptions.MachineKey,
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.Signing
        };
        // CreateNew empêche tout remplacement d'une clé ou d'une CSR existante.
        using var file = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        CngKey? key = null;
        try
        {
            key = CngKey.Create(CngAlgorithm.ECDsaP256, name, p);
            using var ecdsa = new ECDsaCng(key);
            var request = ClientIdentity.CreateRequest(cn, ecdsa, sanUri);
            byte[] pem = Encoding.ASCII.GetBytes(request.CreateSigningRequestPem());
            file.Write(pem);
            file.Flush(true);
            Console.WriteLine("CSR publique créée. Conserver le nom de clé machine pour l'association ultérieure.");
        }
        catch
        {
            // Une clé créée par cette commande uniquement peut être supprimée en cas d'échec.
            key?.Delete();
            file.Dispose();
            File.Delete(output);
            throw;
        }
        finally { key?.Dispose(); }
    }

    private static void SelfTest()
    {
        Registry.TestFixture();
        if (OperatingSystem.IsWindows())
        {
            using var ephemeral = CngKey.Create(CngAlgorithm.ECDsaP256, null, new CngKeyCreationParameters { ExportPolicy = CngExportPolicies.None, KeyUsage = CngKeyUsages.Signing });
            using var ephemeralKey = new ECDsaCng(ephemeral);
            var ephemeralRequest = new CertificateRequest("CN=unit.CngFixture", ephemeralKey, HashAlgorithmName.SHA256);
            CertificateRequest.LoadSigningRequestPem(ephemeralRequest.CreateSigningRequestPem(), HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default);
            if (ephemeral.ExportPolicy != CngExportPolicies.None) throw new InvalidOperationException("Politique CNG fixture invalide.");
            Console.WriteLine("PASS clé CNG éphémère non exportable et CSR.");
            using var exportable = CngKey.Create(CngAlgorithm.ECDsaP256, null, new CngKeyCreationParameters { ExportPolicy = CngExportPolicies.AllowExport | CngExportPolicies.AllowPlaintextExport, KeyUsage = CngKeyUsages.Signing });
            using var exportKey = new ECDsaCng(exportable);
            byte[] fixtureDer = exportKey.ExportPkcs8PrivateKey();
            try
            {
                using var imported = ECDsa.Create();
                imported.ImportPkcs8PrivateKey(fixtureDer, out int bytesRead);
                if (bytesRead != fixtureDer.Length || !imported.ExportSubjectPublicKeyInfo().SequenceEqual(exportKey.ExportSubjectPublicKeyInfo())) throw new InvalidOperationException("Export DER fixture invalide.");
            }
            finally { CryptographicOperations.ZeroMemory(fixtureDer); }
            Console.WriteLine("PASS export PKCS#8 en mémoire pour clé CNG éphémère fixture.");
        }
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=unit.CertRootFixture", key, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var fixture = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-10), DateTimeOffset.UtcNow.AddDays(3));
        if (!fixture.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority ||
            !fixture.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages.HasFlag(X509KeyUsageFlags.CrlSign))
            throw new InvalidOperationException("Profil de la fixture invalide.");
        var crlBuilder = new CertificateRevocationListBuilder();
        crlBuilder.AddEntry(new byte[] { 0x01, 0x23 }, DateTimeOffset.UtcNow.AddMinutes(-1), X509RevocationReason.KeyCompromise);
        byte[] fixtureCrl = crlBuilder.Build(fixture, System.Numerics.BigInteger.One, DateTimeOffset.UtcNow.AddMinutes(30), HashAlgorithmName.SHA256, null, DateTimeOffset.UtcNow.AddMinutes(-1));
        CrlValidator.Validate(fixture.RawData, fixtureCrl, Convert.ToHexString(SHA256.HashData(fixture.RawData)), DateTimeOffset.UtcNow);
        if (!FreshCrlVerifier.ContainsSerial(fixtureCrl, "0123") || FreshCrlVerifier.ContainsSerial(fixtureCrl, "0124")) throw new InvalidOperationException("Lecture des numéros révoqués invalide.");
        using (var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            var source = new CertificateRequest("CN=unit.LeafFixture", leafKey, HashAlgorithmName.SHA256);
            var leafRequest = CertificateRequest.LoadSigningRequestPem(source.CreateSigningRequestPem(), HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default);
            var san = new SubjectAlternativeNameBuilder(); san.AddDnsName("unit.fixture.invalid"); san.AddIpAddress(System.Net.IPAddress.Loopback);
            using var leaf = Registry.CreateLeaf(leafRequest, fixture, "server", san, "http://fixture.invalid/crl", DateTimeOffset.UtcNow, 1, [1, 35]);
            FreshCrlVerifier.ValidateDistributionPoint(leaf, "http://fixture.invalid/crl");
            bool wrongUrlRejected = false;
            try { FreshCrlVerifier.ValidateDistributionPoint(leaf, "http://fixture.invalid/other"); }
            catch (CryptographicException) { wrongUrlRejected = true; }
            if (!wrongUrlRejected) throw new InvalidOperationException("URL CRL incorrecte acceptée.");
            bool missingCdpRejected = false;
            try { FreshCrlVerifier.ValidateDistributionPoint(fixture, "http://fixture.invalid/crl"); }
            catch (CryptographicException) { missingCdpRejected = true; }
            if (!missingCdpRejected) throw new InvalidOperationException("CDP manquant accepté.");
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(fixture);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            if (!chain.Build(leaf) || !leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages.Cast<Oid>().Any(x => x.Value == "1.3.6.1.5.5.7.3.1") || !FreshCrlVerifier.ContainsSerial(fixtureCrl, leaf.SerialNumber)) throw new InvalidOperationException("Émission fixture invalide.");
            string testDir = Path.Combine(Path.GetTempPath(), "kermaria-v213-verifier-fixture-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(testDir);
            try
            {
                string state = Path.Combine(testDir, "checkpoint.json");
                string pin = Convert.ToHexString(SHA256.HashData(fixture.RawData));
                var emptyBuilder = new CertificateRevocationListBuilder();
                byte[] cleanCrl = emptyBuilder.Build(fixture, new System.Numerics.BigInteger(2), DateTimeOffset.UtcNow.AddMinutes(30), HashAlgorithmName.SHA256, null, DateTimeOffset.UtcNow.AddMinutes(-1));
                FreshCrlVerifier.ValidateFetched(leaf, fixture.RawData, pin, cleanCrl, Path.Combine(testDir, "clean.json"), DateTimeOffset.UtcNow);
                bool wrongPinRejected = false;
                try { FreshCrlVerifier.ValidateFetched(leaf, fixture.RawData, new string('0', 64), cleanCrl, Path.Combine(testDir, "bad-pin.json"), DateTimeOffset.UtcNow); }
                catch (CryptographicException) { wrongPinRejected = true; }
                if (!wrongPinRejected) throw new InvalidOperationException("Mauvais pin accepté.");
                bool rejected = false;
                try { FreshCrlVerifier.ValidateFetched(leaf, fixture.RawData, pin, fixtureCrl, state, DateTimeOffset.UtcNow); }
                catch (CryptographicException) { rejected = true; }
                if (!rejected || !File.Exists(state)) throw new InvalidOperationException("Vérification ou persistance du certificat révoqué invalide.");
                byte[] altered = (byte[])fixtureCrl.Clone(); altered[^1] ^= 1;
                rejected = false;
                try { FreshCrlVerifier.ValidateFetched(leaf, fixture.RawData, pin, altered, state, DateTimeOffset.UtcNow); }
                catch (CryptographicException) { rejected = true; }
                if (!rejected) throw new InvalidOperationException("CRL altérée acceptée.");
                Console.WriteLine("PASS bibliothèque CRL fixture : révocation, persistance et signature altérée.");
            }
            finally { foreach (string file in Directory.GetFiles(testDir)) File.Delete(file); Directory.Delete(testDir); }
            Console.WriteLine("PASS émission unit.LeafFixture, chaîne et révocation fixture.");
        }
        string checkpointDirectory = Path.Combine(Path.GetTempPath(), "kermaria-v213-crl-fixture-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(checkpointDirectory);
        try
        {
            string checkpoint = Path.Combine(checkpointDirectory, "state.json");
            string pin = Convert.ToHexString(SHA256.HashData(fixture.RawData));
            byte[] newer = crlBuilder.Build(fixture, new System.Numerics.BigInteger(2), DateTimeOffset.UtcNow.AddMinutes(30), HashAlgorithmName.SHA256, null, DateTimeOffset.UtcNow.AddMinutes(-1));
            new PublicationCheckpoint(checkpoint).Accept(newer, pin);
            new PublicationCheckpoint(checkpoint).Accept(newer, pin);
            Task.WhenAll(Enumerable.Range(0,16).Select(_=>Task.Run(()=>new PublicationCheckpoint(checkpoint).Accept(newer,pin)))).GetAwaiter().GetResult();
            bool rejected = false;
            try { new PublicationCheckpoint(checkpoint).Accept(fixtureCrl, pin); }
            catch (CryptographicException) { rejected = true; }
            if (!rejected) throw new InvalidOperationException("Retour arrière CRL accepté.");
            Console.WriteLine("PASS checkpoint CRL fixture : répétition et retour arrière rejeté.");
        }
        finally
        {
            foreach (string file in Directory.GetFiles(checkpointDirectory)) File.Delete(file);
            Directory.Delete(checkpointDirectory);
        }
        var req = new CertificateRequest("CN=fixture", key, HashAlgorithmName.SHA256);
        string csr = req.CreateSigningRequestPem();
        var loaded = CertificateRequest.LoadSigningRequestPem(csr, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default);
        if (loaded.SubjectName.Name != req.SubjectName.Name || !loaded.PublicKey.ExportSubjectPublicKeyInfo().SequenceEqual(req.PublicKey.ExportSubjectPublicKeyInfo())) throw new InvalidOperationException("Échec de la fixture CSR.");
        byte[] der = req.CreateSigningRequest(); der[^1] ^= 1;
        try { CertificateRequest.LoadSigningRequest(der, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default); }
        catch (CryptographicException) { Console.WriteLine("PASS : unit.CertRootFixture éphémère, CSR valide et signature altérée rejetée."); return; }
        throw new InvalidOperationException("Signature CSR altérée acceptée.");
    }
}

internal sealed class Options
{
    private readonly Dictionary<string, string> values = new(StringComparer.Ordinal);
    internal static Options Parse(string[] args)
    {
        var o = new Options();
        if (args.Length % 2 != 0) throw new ArgumentException("Options attendues par paires --nom valeur.");
        for (int i = 0; i < args.Length; i += 2)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal) || !o.values.TryAdd(args[i][2..], args[i + 1])) throw new ArgumentException("Option invalide ou répétée.");
        }
        return o;
    }
    internal string Required(string name) => values.Remove(name, out var value) && !string.IsNullOrWhiteSpace(value) ? value : throw new ArgumentException($"--{name} requis.");
    internal string? Optional(string name) => values.Remove(name, out var value) ? (!string.IsNullOrWhiteSpace(value) ? value : throw new ArgumentException($"--{name} ne peut pas être vide.")) : null;
    internal void Complete() { if (values.Count != 0) throw new ArgumentException("Option inconnue : " + values.Keys.First()); }
}




