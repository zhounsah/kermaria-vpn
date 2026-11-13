using System.Numerics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Kermaria.Crl;

namespace Kermaria.Pki;

internal sealed class AuthorityState
{
    public int Version { get; set; } = 1;
    public string Profile { get; set; } = "PREPRODUCTION_CANDIDATE";
    public string IssuerSha256 { get; set; } = "";
    public string CrlPath { get; set; } = "";
    public string CrlUrl { get; set; } = "";
    public int CrlHours { get; set; }
    public long CrlNumber { get; set; }
    public List<IssuedRecord> Issued { get; set; } = [];
    public List<RevocationRecord> Revocations { get; set; } = [];
    public List<AuditRecord> Audit { get; set; } = [];
}
internal sealed record IssuedRecord(string Serial, string CertificateSha256);
internal sealed record RevocationRecord(string Serial, DateTimeOffset At, X509RevocationReason Reason);
internal sealed record AuditRecord(string OperationId, string Action, string Target, DateTimeOffset At)
{
    public string Actor { get; init; } = Environment.UserDomainName + "\\" + Environment.UserName;
}

internal static class Registry
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };
    internal static void TestFixture()
    {
        string dir = Path.Combine(Path.GetTempPath(), "kermaria-v213-registry-fixture-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        string statePath = Path.Combine(dir, "state.json");
        string crlPath = Path.Combine(dir, "fixture.crl");
        try
        {
            using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var rootRequest = new CertificateRequest("CN=unit.CertRootFixture", rootKey, HashAlgorithmName.SHA256);
            rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
            rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            var now = DateTimeOffset.UtcNow;
            using var root = rootRequest.CreateSelfSigned(now.AddMinutes(-10), now.AddDays(10));
            string pin = Convert.ToHexString(SHA256.HashData(root.RawData));
            var builder = new CertificateRevocationListBuilder();
            File.WriteAllBytes(crlPath, builder.Build(root, BigInteger.One, now.AddHours(2), HashAlgorithmName.SHA256, null, now.AddMinutes(-1)));
            using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            const string uri1 = "urn:kermaria:update:PREPRODUCTION_CANDIDATE:preprod-v213:v213-c1";
            const string uri2 = "urn:kermaria:update:PREPRODUCTION_CANDIDATE:preprod-v213:v213-c2";
            var csrRequest = ClientIdentity.CreateRequest("v213-c1", leafKey, uri1);
            string csrPath = Path.Combine(dir, "fixture.csr.pem");
            string certPath = Path.Combine(dir, "fixture.cert.pem");
            File.WriteAllText(csrPath, csrRequest.CreateSigningRequestPem());
            string[] config = ["--state", statePath, "--profile", "PREPRODUCTION_CANDIDATE", "--issuer-sha256", pin, "--crl-path", crlPath, "--crl-url", "http://fixture.invalid/crl", "--crl-hours", "24", "--operation-id", "11111111-1111-1111-1111-111111111111"];
            Configure(Options.Parse(config));
            Configure(Options.Parse(config));
            var initialState = Read(statePath);
            initialState.CrlNumber = 1;
            Replace(statePath, JsonSerializer.SerializeToUtf8Bytes(initialState, Json));
            string[] issue = ["--state", statePath, "--operation-id", "33333333-3333-3333-3333-333333333333", "--csr", csrPath, "--out", certPath, "--kind", "client", "--subject-cn", "v213-c1", "--san-uri", uri1, "--days", "1"];
            void MustReject(string[] args, string caseName)
            {
                bool didReject = false;
                try { Issue(Options.Parse(args), root); } catch (Exception ex) when (ex is ArgumentException or CryptographicException) { didReject = true; }
                if (!didReject || Read(statePath).Issued.Count != 0 || File.Exists(certPath)) throw new InvalidOperationException("Cas refusé incorrect : " + caseName);
            }
            string[] wrongUri = (string[])issue.Clone(); wrongUri[Array.IndexOf(wrongUri, "--san-uri") + 1] = uri2;
            MustReject(wrongUri, "URI CSR différente");
            string[] wrongCn = (string[])issue.Clone(); wrongCn[Array.IndexOf(wrongCn, "--subject-cn") + 1] = "v213-c2";
            MustReject(wrongCn, "sujet CSR différent");
            string[] wrongDns = (string[])issue.Clone(); wrongDns[Array.IndexOf(wrongDns, "--san-uri") + 1] = "client.fixture.invalid";
            MustReject(wrongDns, "DNS client interdit");
            string[] wrongProfile = (string[])issue.Clone(); wrongProfile[Array.IndexOf(wrongProfile, "--san-uri") + 1] = "urn:kermaria:update:LAB_ONLY:preprod-v213:v213-c1";
            MustReject(wrongProfile, "profil URI incorrect");
            string[] wrongOrganization = (string[])issue.Clone(); wrongOrganization[Array.IndexOf(wrongOrganization, "--san-uri") + 1] = "urn:kermaria:update:PREPRODUCTION_CANDIDATE:autre-organisation:v213-c1";
            MustReject(wrongOrganization, "organisation CSR différente");
            foreach (string invalid in new[] { "urn:kermaria:update:PREPRODUCTION_CANDIDATE::client", "urn:kermaria:update:PREPRODUCTION_CANDIDATE:org:", "urn:kermaria:update:PREPRODUCTION_CANDIDATE:org:client:extra", "urn:kermaria:update:PREPRODUCTION_CANDIDATE:ORG:client", "urn:kermaria:update:PREPRODUCTION_CANDIDATE:-org:client", "urn:kermaria:update:PREPRODUCTION_CANDIDATE:org:client_1", "urn:kermaria:update:PREPRODUCTION_CANDIDATE:org:" + new string('a', 65) })
            {
                bool invalidRejected = false;
                try { ClientIdentity.ValidateUri(invalid); } catch (ArgumentException) { invalidRejected = true; }
                if (!invalidRejected) throw new InvalidOperationException("URI malformée acceptée.");
            }
            ClientIdentity.ValidateUri("urn:kermaria:update:PREPRODUCTION_CANDIDATE:autre-organisation:poste-42");
            string missingPath = Path.Combine(dir, "missing-san.csr.pem");
            File.WriteAllText(missingPath, ClientIdentity.CreateRequest("v213-c1", leafKey, null).CreateSigningRequestPem());
            string[] missing = (string[])issue.Clone(); missing[Array.IndexOf(missing, "--csr") + 1] = missingPath;
            MustReject(missing, "SAN URI absente");
            var mixedRequest = new CertificateRequest("CN=v213-c1", leafKey, HashAlgorithmName.SHA256);
            var mixedNames = new SubjectAlternativeNameBuilder(); mixedNames.AddUri(new Uri(uri1)); mixedNames.AddDnsName("fixture.invalid"); mixedRequest.CertificateExtensions.Add(mixedNames.Build());
            string mixedPath = Path.Combine(dir, "mixed.csr.pem"); File.WriteAllText(mixedPath, mixedRequest.CreateSigningRequestPem());
            string[] mixed = (string[])issue.Clone(); mixed[Array.IndexOf(mixed, "--csr") + 1] = mixedPath;
            MustReject(mixed, "SAN multiple");
            var duplicateRequest = new CertificateRequest("CN=v213-c1", leafKey, HashAlgorithmName.SHA256);
            var duplicateNames = new SubjectAlternativeNameBuilder(); duplicateNames.AddUri(new Uri(uri1)); duplicateNames.AddUri(new Uri(uri1)); duplicateRequest.CertificateExtensions.Add(duplicateNames.Build());
            string duplicatePath = Path.Combine(dir, "duplicate-uri.csr.pem"); File.WriteAllText(duplicatePath, duplicateRequest.CreateSigningRequestPem());
            string[] duplicate = (string[])issue.Clone(); duplicate[Array.IndexOf(duplicate, "--csr") + 1] = duplicatePath;
            MustReject(duplicate, "SAN URI dupliquée");
            byte[] invalidDer = csrRequest.CreateSigningRequest(); invalidDer[^1] ^= 1;
            string badPath = Path.Combine(dir, "bad.csr.pem"); File.WriteAllText(badPath, PemEncoding.WriteString("CERTIFICATE REQUEST", invalidDer));
            string[] forged = (string[])issue.Clone(); forged[Array.IndexOf(forged, "--csr") + 1] = badPath;
            MustReject(forged, "signature CSR altérée");
            Issue(Options.Parse(issue), root);
            Issue(Options.Parse(issue), root); // completed idempotent path, without reopening the CA
            var state = Read(statePath);
            if (state.Issued.Count != 1 || state.Audit.Count != 3) throw new InvalidOperationException("Émission fixture non persistée.");
            using (var cert = Bootstrap.ReadPublicCertificate(certPath))
            {
                var san = cert.Extensions.Cast<X509Extension>().Single(e => e.Oid?.Value == "2.5.29.17");
                var parsed = new System.Formats.Asn1.AsnReader(san.RawData, System.Formats.Asn1.AsnEncodingRules.DER).ReadSequence();
                string value = parsed.ReadCharacterString(System.Formats.Asn1.UniversalTagNumber.IA5String, new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 6));
                parsed.ThrowIfNotEmpty();
                if (value != uri1 || !cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages.Cast<Oid>().Any(x => x.Value == "1.3.6.1.5.5.7.3.2")) throw new InvalidOperationException("URI ou EKU certificat client invalide.");
                FreshCrlVerifier.ValidateDistributionPoint(cert, "http://fixture.invalid/crl");
            }
            using var leafKey2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var csr2 = ClientIdentity.CreateRequest("v213-c2", leafKey2, uri2);
            string csrPath2 = Path.Combine(dir, "fixture2.csr.pem");
            string certPath2 = Path.Combine(dir, "fixture2.cert.pem");
            File.WriteAllText(csrPath2, csr2.CreateSigningRequestPem());
            string[] issue2 = ["--state", statePath, "--operation-id", "55555555-5555-5555-5555-555555555555", "--csr", csrPath2, "--out", certPath2, "--kind", "client", "--subject-cn", "v213-c2", "--san-uri", uri2, "--days", "1"];
            Issue(Options.Parse(issue2), root);
            using (var cert2 = Bootstrap.ReadPublicCertificate(certPath2))
            {
                var san2 = cert2.Extensions.Cast<X509Extension>().Single(e => e.Oid?.Value == "2.5.29.17");
                var parsed2 = new System.Formats.Asn1.AsnReader(san2.RawData, System.Formats.Asn1.AsnEncodingRules.DER).ReadSequence();
                string value2 = parsed2.ReadCharacterString(System.Formats.Asn1.UniversalTagNumber.IA5String, new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 6));
                parsed2.ThrowIfNotEmpty();
                if (value2 != uri2) throw new InvalidOperationException("URI certificat C2 invalide.");
            }
            state = Read(statePath);
            if (state.Issued.Count != 2 || state.Audit.Count != 5) throw new InvalidOperationException("Émission C2 fixture non persistée.");
            using var serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var serverCsr = ClientIdentity.CreateRequest("unit.ServerFixture", serverKey, null);
            string serverCsrPath = Path.Combine(dir, "server.csr.pem");
            string serverCertPath = Path.Combine(dir, "server.cert.pem");
            File.WriteAllText(serverCsrPath, serverCsr.CreateSigningRequestPem());
            string[] serverIssue = ["--state", statePath, "--operation-id", "66666666-6666-6666-6666-666666666666", "--csr", serverCsrPath, "--out", serverCertPath, "--kind", "server", "--subject-cn", "unit.ServerFixture", "--sans", "192.0.2.1,server.fixture.invalid", "--days", "1"];
            Issue(Options.Parse(serverIssue), root);
            using (var serverCert = Bootstrap.ReadPublicCertificate(serverCertPath))
            {
                var ext = serverCert.Extensions.Cast<X509Extension>().Single(e => e.Oid?.Value == "2.5.29.17");
                var names = new X509SubjectAlternativeNameExtension(ext.RawData, ext.Critical);
                if (!names.EnumerateDnsNames().SequenceEqual(["server.fixture.invalid"]) || !names.EnumerateIPAddresses().Select(x => x.ToString()).SequenceEqual(["192.0.2.1"])) throw new InvalidOperationException("SAN serveur fixture modifiés.");
            }
            state = Read(statePath);
            if (state.Issued.Count != 3 || state.Audit.Count != 7) throw new InvalidOperationException("Émission serveur fixture non persistée.");
            const string otherUri = "urn:kermaria:update:PREPRODUCTION_CANDIDATE:autre-organisation:poste-42";
            using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var otherCsr = ClientIdentity.CreateRequest("poste-42", otherKey, otherUri);
            string otherCsrPath = Path.Combine(dir, "other.csr.pem");
            string otherCertPath = Path.Combine(dir, "other.cert.pem");
            File.WriteAllText(otherCsrPath, otherCsr.CreateSigningRequestPem());
            string[] otherIssue = ["--state", statePath, "--operation-id", "77777777-7777-7777-7777-777777777777", "--csr", otherCsrPath, "--out", otherCertPath, "--kind", "client", "--subject-cn", "poste-42", "--san-uri", otherUri, "--days", "1"];
            Issue(Options.Parse(otherIssue), root);
            using (var otherCert = Bootstrap.ReadPublicCertificate(otherCertPath))
            {
                var ext = otherCert.Extensions.Cast<X509Extension>().Single(e => e.Oid?.Value == "2.5.29.17");
                var names = new System.Formats.Asn1.AsnReader(ext.RawData, System.Formats.Asn1.AsnEncodingRules.DER).ReadSequence();
                string actual = names.ReadCharacterString(System.Formats.Asn1.UniversalTagNumber.IA5String, new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 6));
                names.ThrowIfNotEmpty();
                if (actual != otherUri) throw new InvalidOperationException("URI de la seconde organisation incorrecte.");
            }
            state = Read(statePath);
            if (state.Issued.Count != 4 || state.Audit.Count != 9) throw new InvalidOperationException("Émission seconde organisation non persistée.");
            string serial = state.Issued[0].Serial;
            string[] revoke = ["--state", statePath, "--serial", serial, "--reason", "KeyCompromise", "--operation-id", "22222222-2222-2222-2222-222222222222"];
            Revoke(Options.Parse(revoke));
            Revoke(Options.Parse(revoke));
            state = Read(statePath);
            if (state.Revocations.Count != 1 || state.Audit.Count != 10 || new FileInfo(crlPath).Length != 0) throw new InvalidOperationException("Registre fixture incohérent.");
            bool rejected = false;
            try { Revoke(Options.Parse(["--state", statePath, "--serial", serial, "--reason", "Superseded", "--operation-id", "22222222-2222-2222-2222-222222222222"])); }
            catch (InvalidOperationException) { rejected = true; }
            if (!rejected) throw new InvalidOperationException("Réemploi contradictoire accepté.");
            string[] renew = ["--state", statePath, "--operation-id", "44444444-4444-4444-4444-444444444444"];
            Renew(Options.Parse(renew), root);
            Renew(Options.Parse(renew), root);
            state = Read(statePath);
            byte[] renewed = File.ReadAllBytes(crlPath);
            CrlValidator.Validate(root.RawData, renewed, pin, DateTimeOffset.UtcNow);
            if (state.CrlNumber != 2 || !FreshCrlVerifier.ContainsSerial(renewed, serial) || state.Audit.Count != 12) throw new InvalidOperationException("Renouvellement fixture incohérent.");
            Console.WriteLine("PASS registre fixture : émission, révocation, renouvellement, persistance et idempotence.");
        }
        finally
        {
            foreach (string file in Directory.GetFiles(dir)) File.Delete(file);
            Directory.Delete(dir);
        }
    }
    internal static string CanonicalSerial(string value)
    {
        if (value.Length is < 2 or > 40 || value.Length % 2 != 0) throw new ArgumentException("Numéro de série hexadécimal invalide.");
        byte[] bytes = Convert.FromHexString(value);
        if ((bytes[0] & 128) != 0 || bytes.All(b => b == 0)) throw new ArgumentException("Numéro de série positif requis.");
        return Convert.ToHexString(bytes).TrimStart('0') is { Length: > 0 } hex ? (hex.Length % 2 == 0 ? hex : "0" + hex) : throw new ArgumentException("Série nulle.");
    }
    internal static void Configure(Options o)
    {
        string path = Absolute(o.Required("state"));
        string profile = o.Required("profile");
        string sha = o.Required("issuer-sha256").ToUpperInvariant();
        string crl = Absolute(o.Required("crl-path"));
        string crlUrl = o.Required("crl-url");
        int hours = int.Parse(o.Required("crl-hours"), System.Globalization.CultureInfo.InvariantCulture);
        string id = OperationId(o.Required("operation-id")); o.Complete();
        if (profile != "PREPRODUCTION_CANDIDATE" || Convert.FromHexString(sha).Length != 32 || hours is < 1 or > 720 || !Uri.TryCreate(crlUrl, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttp || !string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment)) throw new ArgumentException("Configuration préproduction invalide.");
        if (string.Equals(path, crl, StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("Registre et CRL doivent avoir des chemins distincts.");
        using var gate = Lock(path);
        if (File.Exists(path))
        {
            var existing = Read(path);
            if (existing.IssuerSha256 == sha && existing.CrlPath == crl && existing.CrlUrl == crlUrl && existing.CrlHours == hours && Prior(existing, id, "configure", sha)) { Console.WriteLine("Configuration déjà enregistrée."); return; }
            throw new IOException("Registre existant : aucune reconfiguration implicite.");
        }
        var state = new AuthorityState { IssuerSha256 = sha, CrlPath = crl, CrlUrl = crlUrl, CrlHours = hours };
        state.Audit.Add(new(id, "configure", sha, DateTimeOffset.UtcNow));
        WriteNew(path, JsonSerializer.SerializeToUtf8Bytes(state, Json));
    }
    internal static void Issue(Options o, X509Certificate2? fixtureAuthority = null)
    {
        if (fixtureAuthority is null && !OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Magasin Windows requis.");
        string path = Absolute(o.Required("state"));
        string id = OperationId(o.Required("operation-id"));
        string csrPath = Absolute(o.Required("csr"));
        string output = Absolute(o.Required("out"));
        string kind = o.Required("kind");
        string cn = o.Required("subject-cn");
        string? sansArg = o.Optional("sans");
        string? uriArg = o.Optional("san-uri");
        int days = int.Parse(o.Required("days"), System.Globalization.CultureInfo.InvariantCulture);
        o.Complete();
        if (kind is not ("server" or "client") || days is < 1 or > 397 || string.IsNullOrWhiteSpace(cn) || cn.Length > 64 || cn.IndexOfAny([',', '=', '+', '"', '\\', '<', '>', ';', '\0']) >= 0) throw new ArgumentException("Profil, sujet ou durée invalide.");
        if ((sansArg is null) == (uriArg is null) || (kind == "server" && uriArg is not null)) throw new ArgumentException("Client : --san-uri ; serveur : --sans DNS/IP.");
        string sans = uriArg ?? sansArg!;
        var sanBuilder = new SubjectAlternativeNameBuilder();
        if (kind == "client")
        {
            ClientIdentity.ValidateUri(sans);
            sanBuilder.AddUri(new Uri(sans, UriKind.Absolute));
        }
        else
        {
            string[] names = sans.Split(',', StringSplitOptions.TrimEntries);
            if (names.Length is < 1 or > 16 || names.Any(string.IsNullOrWhiteSpace) || names.Distinct(StringComparer.OrdinalIgnoreCase).Count() != names.Length) throw new ArgumentException("SAN invalides ou en double.");
            foreach (string name in names)
            {
                if (IPAddress.TryParse(name, out var ip)) sanBuilder.AddIpAddress(ip);
                else if (Uri.CheckHostName(name) == UriHostNameType.Dns && !name.Contains('*')) sanBuilder.AddDnsName(name);
                else throw new ArgumentException("SAN DNS ou IP invalide.");
            }
        }
        byte[] csrBytes = File.ReadAllBytes(csrPath);
        if (csrBytes.Length is 0 or > 65536) throw new ArgumentException("Taille CSR invalide.");
        string fingerprint = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { CsrSha256 = Convert.ToHexString(SHA256.HashData(csrBytes)), output, kind, cn, sans, days })));
        using var gate = Lock(path);
        var state = Read(path);
        var previous = state.Audit.Where(x => x.OperationId == id).ToArray();
        if (previous.Length != 0)
        {
            var reservation = previous.SingleOrDefault(x => x.Action == "issue-reserved");
            var completed = previous.SingleOrDefault(x => x.Action == "issue-complete");
            if (previous.Length == 2 && reservation is not null && completed is not null && reservation.Target == completed.Target + ":" + fingerprint && File.Exists(output))
            {
                using var existing = Bootstrap.ReadPublicCertificate(output);
                var recorded = state.Issued.SingleOrDefault(x => x.Serial == completed.Target);
                if (recorded is not null && recorded.CertificateSha256 == Convert.ToHexString(SHA256.HashData(existing.RawData))) { Console.WriteLine("Émission déjà achevée : résultat identique."); return; }
            }
            throw new InvalidOperationException("Opération déjà utilisée ou incomplète ; examiner l'audit et la sortie avant reprise.");
        }
        if (File.Exists(output)) throw new IOException("Sortie déjà présente.");
        var req = CertificateRequest.LoadSigningRequestPem(Encoding.ASCII.GetString(csrBytes), HashAlgorithmName.SHA256, kind == "client" ? CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions : CertificateRequestLoadOptions.Default);
        if (!req.SubjectName.RawData.AsSpan().SequenceEqual(new X500DistinguishedName($"CN={cn}").RawData)) throw new CryptographicException("Sujet CSR non approuvé.");
        if (kind == "client") ClientIdentity.VerifyRequestedUri(req, sans);
        using (var publicKey = req.PublicKey.GetECDsaPublicKey())
            if (publicKey is null || publicKey.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value) throw new CryptographicException("Clé P-256 requise.");
        using var store = fixtureAuthority is null ? new X509Store(StoreName.My, StoreLocation.LocalMachine) : null;
        if (store is not null) store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var matches = fixtureAuthority is not null ? new[] { fixtureAuthority } : store!.Certificates.Cast<X509Certificate2>().Where(c => Convert.ToHexString(SHA256.HashData(c.RawData)) == state.IssuerSha256).ToArray();
        if (matches.Length != 1 || Convert.ToHexString(SHA256.HashData(matches[0].RawData)) != state.IssuerSha256) throw new InvalidOperationException("CA épinglée absente ou ambiguë.");
        var ca = matches[0];
        using var ownedCa = fixtureAuthority is null ? ca : null;
        var now = DateTimeOffset.UtcNow;
        if (!ca.HasPrivateKey || !ca.Extensions.OfType<X509BasicConstraintsExtension>().Any(x => x.CertificateAuthority) || !ca.Extensions.OfType<X509KeyUsageExtension>().Any(x => x.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign) && x.KeyUsages.HasFlag(X509KeyUsageFlags.CrlSign)) || now.AddMinutes(-5) < ca.NotBefore.ToUniversalTime() || now.AddDays(days) > ca.NotAfter.ToUniversalTime()) throw new InvalidOperationException("CA, droits ou validité insuffisants.");
        byte[] crl = File.ReadAllBytes(state.CrlPath);
        CrlValidator.Validate(ca.RawData, crl, state.IssuerSha256, now);
        if (state.Revocations.Any(x => !FreshCrlVerifier.ContainsSerial(crl, x.Serial))) throw new InvalidOperationException("CRL publiée en retard sur le registre de révocation.");
        byte[] serial = RandomNumberGenerator.GetBytes(20); serial[0] &= 0x7f; serial[0] |= 1;
        string serialHex = Convert.ToHexString(serial);
        // Reserve before signing; interrupted operations are quarantined for review.
        state.Audit.Add(new(id, "issue-reserved", serialHex + ":" + fingerprint, now));
        Replace(path, JsonSerializer.SerializeToUtf8Bytes(state, Json));
        using var cert = CreateLeaf(req, ca, kind, sanBuilder, state.CrlUrl, now, days, serial);
        WriteNew(output, Encoding.ASCII.GetBytes(cert.ExportCertificatePem()));
        state.Issued.Add(new(serialHex, Convert.ToHexString(SHA256.HashData(cert.RawData))));
        state.Audit.Add(new(id, "issue-complete", serialHex, DateTimeOffset.UtcNow));
        Replace(path, JsonSerializer.SerializeToUtf8Bytes(state, Json));
        Console.WriteLine($"Certificat public émis : {serialHex}.");
    }

    internal static X509Certificate2 CreateLeaf(CertificateRequest req, X509Certificate2 ca, string kind, SubjectAlternativeNameBuilder san, string crlUrl, DateTimeOffset now, int days, byte[] serial)
    {
        if (kind is not ("server" or "client")) throw new ArgumentException("Type invalide.");
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(kind == "server" ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2") }, false));
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([crlUrl]));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        return req.Create(ca, now.AddMinutes(-5), now.AddDays(days), serial);
    }

    internal static void Revoke(Options o)
    {
        string path = Absolute(o.Required("state"));
        string serial = CanonicalSerial(o.Required("serial"));
        string id = OperationId(o.Required("operation-id"));
        string reasonText = o.Required("reason"); o.Complete();
        if (!Enum.TryParse<X509RevocationReason>(reasonText, false, out var reason) || !Enum.IsDefined(reason) || reason == X509RevocationReason.RemoveFromCrl) throw new ArgumentException("Motif de révocation invalide.");
        using var gate = Lock(path);
        var state = Read(path);
        string target = serial + ":" + reason;
        if (Prior(state, id, "revoke", target)) return;
        if (!state.Issued.Any(x => CanonicalSerial(x.Serial) == serial)) throw new InvalidOperationException("Certificat absent du registre d'émission ; révocation refusée.");
        if (state.Revocations.Any(x => CanonicalSerial(x.Serial) == serial)) throw new InvalidOperationException("Certificat déjà révoqué sous une autre opération.");
        var now = DateTimeOffset.UtcNow;
        // Withdraw before changing the registry: any crash leaves publication unavailable,
        // rather than deliberately continuing to publish a CRL missing this revocation.
        Replace(state.CrlPath, []);
        state.Revocations.Add(new(serial, now, reason));
        state.Audit.Add(new(id, "revoke", target, now));
        Replace(path, JsonSerializer.SerializeToUtf8Bytes(state, Json));
        Console.WriteLine("Révocation enregistrée ; publication CRL requise avant toute admission.");
    }
    internal static void Renew(Options o, X509Certificate2? fixtureAuthority = null)
    {
        if (fixtureAuthority is null && !OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Magasin Windows requis.");
        string path = Absolute(o.Required("state"));
        string id = OperationId(o.Required("operation-id")); o.Complete();
        using var gate = Lock(path);
        var state = Read(path);
        // An existing operation must never silently mint a second CRL number.
        var previous = state.Audit.Where(x => x.OperationId == id).ToArray();
        if (previous.Length != 0)
        {
            if (previous.Length == 2 && previous[0].Action == "renew-reserved" && previous[1].Action == "renew-signed" && File.Exists(state.CrlPath))
            {
                string expected = state.CrlNumber.ToString(System.Globalization.CultureInfo.InvariantCulture) + ":" + Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(state.CrlPath)));
                if (previous[1].Target == expected && previous[0].Target == state.CrlNumber.ToString(System.Globalization.CultureInfo.InvariantCulture)) { Console.WriteLine("CRL déjà publiée pour cette opération."); return; }
            }
            throw new InvalidOperationException("Opération déjà utilisée ou publication incomplète : inspecter l'état et la CRL avant reprise.");
        }
        using var store = fixtureAuthority is null ? new X509Store(StoreName.My, StoreLocation.LocalMachine) : null;
        if (store is not null) store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var matches = fixtureAuthority is not null ? new[] { fixtureAuthority } : store!.Certificates.Cast<X509Certificate2>().Where(c => Convert.ToHexString(SHA256.HashData(c.RawData)) == state.IssuerSha256).ToArray();
        if (matches.Length != 1 || Convert.ToHexString(SHA256.HashData(matches[0].RawData)) != state.IssuerSha256) throw new InvalidOperationException("CA épinglée absente ou ambiguë.");
        var ca = matches[0];
        using var ownedCa = fixtureAuthority is null ? ca : null;
        if (!ca.HasPrivateKey || !ca.Extensions.OfType<X509BasicConstraintsExtension>().Any(x => x.CertificateAuthority) || !ca.Extensions.OfType<X509KeyUsageExtension>().Any(x => x.KeyUsages.HasFlag(X509KeyUsageFlags.CrlSign))) throw new InvalidOperationException("Clé CA ou usage cRLSign absent.");
        var now = DateTimeOffset.UtcNow;
        if (now < ca.NotBefore.ToUniversalTime() || now.AddHours(state.CrlHours) > ca.NotAfter.ToUniversalTime()) throw new InvalidOperationException("Validité CA insuffisante.");
        var builder = new CertificateRevocationListBuilder();
        foreach (var revoked in state.Revocations) builder.AddEntry(Convert.FromHexString(CanonicalSerial(revoked.Serial)), revoked.At, revoked.Reason);
        long number = checked(state.CrlNumber + 1);
        // Persist the high-water mark and operation while holding the registry lock,
        // before invoking the signing key. A crash can skip, but never reuse, a number.
        state.CrlNumber = number;
        state.Audit.Add(new(id, "renew-reserved", number.ToString(System.Globalization.CultureInfo.InvariantCulture), now));
        Replace(path, JsonSerializer.SerializeToUtf8Bytes(state, Json));
        using var rsa = ca.GetRSAPrivateKey();
        byte[] crl = builder.Build(ca, new BigInteger(number), now.AddHours(state.CrlHours), HashAlgorithmName.SHA256, rsa is null ? null : RSASignaturePadding.Pkcs1, now.AddMinutes(-1));
        state.Audit.Add(new(id, "renew-signed", number.ToString(System.Globalization.CultureInfo.InvariantCulture) + ":" + Convert.ToHexString(SHA256.HashData(crl)), now));
        Replace(path, JsonSerializer.SerializeToUtf8Bytes(state, Json));
        // Commit registry first: a crash requires reconciliation, never reuse a number.
        Replace(state.CrlPath, crl);
        Console.WriteLine($"CRL numéro {number} publiée ; vérifier la cohérence du registre et de la publication.");
    }
    internal static bool Prior(AuthorityState state, string id, string action, string target)
    {
        var prior = state.Audit.Where(x => x.OperationId == id).ToArray();
        if (prior.Length == 0) return false;
        if (prior.Length == 1 && prior[0].Action == action && prior[0].Target == target) return true;
        throw new InvalidOperationException("Identifiant d'opération déjà utilisé pour une autre action.");
    }
    private static string OperationId(string id) => Guid.TryParseExact(id, "D", out var guid) && guid != Guid.Empty ? guid.ToString("D") : throw new ArgumentException("UUID d'opération requis.");
    private static string Absolute(string path) => Path.IsPathFullyQualified(path) ? Path.GetFullPath(path) : throw new ArgumentException("Chemin absolu requis.");
    private static FileStream Lock(string path) => new(path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
    private static AuthorityState Read(string path)
    {
        var state = JsonSerializer.Deserialize<AuthorityState>(File.ReadAllBytes(path), Json) ?? throw new InvalidDataException("Registre invalide.");
        if (state.Version != 1 || state.Profile != "PREPRODUCTION_CANDIDATE" || Convert.FromHexString(state.IssuerSha256).Length != 32 || !Path.IsPathFullyQualified(state.CrlPath) || state.CrlHours is < 1 or > 720 || state.CrlNumber < 0) throw new InvalidDataException("Registre invalide.");
        return state;
    }
    private static void WriteNew(string path, byte[] data)
    {
        using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        file.Write(data); file.Flush(true);
    }
    private static void Replace(string path, byte[] data)
    {
        string temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try { WriteNew(temp, data); File.Move(temp, path, true); }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }
}


