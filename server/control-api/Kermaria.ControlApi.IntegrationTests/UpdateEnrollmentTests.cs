using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

public static class UpdateEnrollmentTests
{
    public static void Run()
    {
        static void Check(bool okay, string message) { if (!okay) throw new Exception(message); }
        static void Reject(Action action, string message)
        {
            try { action(); } catch (Exception e) when (e is InvalidDataException or CryptographicException) { return; }
            throw new Exception(message);
        }
        var root = Path.Combine(Path.GetTempPath(), "kvp-enrollment-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var path = Path.Combine(root, "enrollment.jsonl");
        var now = DateTimeOffset.UtcNow;
        var actor = new Principal("admin", "admin", "org-lab");
        var other = new Principal("foreign", "admin", "org-other");
        var auditor = new Principal("auditor", "auditor", "org-lab");
        static (byte[] Csr, byte[] Certificate) Identity(string org, string client, DateTimeOffset now, ECDsa? supplied = null, bool codeSigning = false, bool isCa = false)
        {
            using var created = supplied is null ? ECDsa.Create(ECCurve.NamedCurves.nistP256) : null;
            var key = supplied ?? created!;
            var request = new CertificateRequest("CN=Fixture", key, HashAlgorithmName.SHA256);
            var san = new SubjectAlternativeNameBuilder(); san.AddUri(new Uri($"urn:kermaria:update:LAB_ONLY:{org}:{client}"));
            request.CertificateExtensions.Add(san.Build());
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(codeSigning ? "1.3.6.1.5.5.7.3.3" : "1.3.6.1.5.5.7.3.2") }, false));
            if (isCa) request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            return (request.CreateSigningRequest(), request.CreateSelfSigned(now.AddMinutes(-1), now.AddHours(1)).RawData);
        }
        try
        {
            using var clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var (csr, cert) = Identity("org-lab", "client-a", now, clientKey);
            var (foreignCsr, foreignCert) = Identity("org-other", "client-a", now);
            var (sharedForeignCsr, _) = Identity("org-other", "client-a", now, clientKey);
            var (sharedForeignOtherClientCsr, _) = Identity("org-other", "client-b", now, clientKey);
            var (sharedClientCsr, _) = Identity("org-lab", "client-b", now, clientKey);
            var (codeSignCsr, codeSignCert) = Identity("org-lab", "client-a", now, clientKey, codeSigning: true);
            var (_, caCert) = Identity("org-lab", "client-a", now, clientKey, isCa: true);
            var requestId = Guid.NewGuid(); var requestKey = Guid.NewGuid(); var approvalKey = Guid.NewGuid();
            using (var store = new UpdateEnrollmentStore(path, _ => true))
            {
                Reject(() => store.Request(auditor, Guid.NewGuid(), "reason", "client-a", Guid.NewGuid(), csr, now), "Auditeur accepté");
                Reject(() => store.Request(actor, Guid.NewGuid(), "reason", "client-a", Guid.NewGuid(), foreignCsr, now), "CSR étranger accepté");
                Reject(() => store.Request(actor, Guid.NewGuid(), "reason", "client-a", Guid.NewGuid(), codeSignCsr, now), "CSR Code Signing accepté");
                var corrupted = (byte[])csr.Clone(); corrupted[^1] ^= 1;
                Reject(() => store.Request(actor, Guid.NewGuid(), "reason", "client-a", Guid.NewGuid(), corrupted, now), "Preuve de possession invalide acceptée");
                var requested = store.Request(actor, requestKey, "reason", "client-a", requestId, csr, now);
                Check(requested.Created && requested.Entry.State == "requested", "Demande absente");
                Reject(() => store.Request(other, Guid.NewGuid(), "reason", "client-a", Guid.NewGuid(), sharedForeignCsr, now), "Clé partagée entre organisations acceptée");
                Reject(() => store.Request(actor, Guid.NewGuid(), "reason", "client-b", Guid.NewGuid(), sharedClientCsr, now), "Clé partagée entre clients acceptée");
                Check(!store.Request(actor, requestKey, "reason", "client-a", requestId, csr, now).Created, "Rejeu de demande non idempotent");
                Reject(() => store.Request(actor, requestKey, "different", "client-a", requestId, csr, now), "Collision d'idempotence acceptée");
                Reject(() => store.Approve(other, Guid.NewGuid(), "reason", requestId, cert, now), "Organisation étrangère approuvée");
                Reject(() => store.Approve(actor, Guid.NewGuid(), "reason", requestId, foreignCert, now), "Certificat étranger accepté");
                Reject(() => store.Approve(actor, Guid.NewGuid(), "reason", requestId, codeSignCert, now), "Code Signing accepté");
                Reject(() => store.Approve(actor, Guid.NewGuid(), "reason", requestId, caCert, now), "Certificat CA accepté");
                Reject(() => store.Approve(actor, Guid.NewGuid(), "reason", requestId, cert, now.AddHours(2)), "Certificat expiré accepté");
                var approved = store.Approve(actor, approvalKey, "reason", requestId, cert, now);
                Check(approved.Created && approved.Entry.State == "approved", "Approbation absente");
                using var parsed = X509CertificateLoader.LoadCertificate(cert);
                Check(UpdateMachineIdentity.Resolve(parsed, store.Read("org-lab"), now) == "client-a", "Identité approuvée refusée");
                Check(UpdateMachineIdentity.Resolve(parsed, store.Read("org-lab"), now.AddHours(2)) is null, "Identité expirée admise");
                Check(!store.Approve(actor, approvalKey, "reason", requestId, cert, now).Created, "Rejeu d'approbation non idempotent");
                store.Revoke(actor, Guid.NewGuid(), "reason", requestId, now);
                Check(UpdateMachineIdentity.Resolve(parsed, store.Read("org-lab"), now) is null, "Révocation ignorée");
                Reject(() => store.Approve(actor, approvalKey, "reason", requestId, cert, now), "Rejeu d'approbation après révocation accepté");
                Reject(() => store.Request(other, Guid.NewGuid(), "reason", "client-a", Guid.NewGuid(), sharedForeignCsr, now), "Clé révoquée réaffectée à une autre organisation");
            }
            using (var reopened = new UpdateEnrollmentStore(path, _ => true))
            {
                Check(reopened.Read("org-lab") is [{ State: "revoked" }] && reopened.Read("org-other").Length == 0, "Reprise ou isolation incorrecte");
                Reject(() => reopened.Request(other, Guid.NewGuid(), "reason", "client-a", Guid.NewGuid(), sharedForeignCsr, now), "Liaison de clé perdue après redémarrage");
                Check(reopened.Request(actor, Guid.NewGuid(), "reason", "client-a", Guid.NewGuid(), csr, now).Created, "Renouvellement de la même identité refusé");
                Check(reopened.Request(other, Guid.NewGuid(), "reason", "client-a", Guid.NewGuid(), foreignCsr, now).Created, "Clé distincte d'une autre organisation refusée");
            }
            // Simulate a legacy journal with a key previously accepted for another organization.
            var legacy = Path.Combine(root, "legacy.jsonl");
            using (var independent = new UpdateEnrollmentStore(legacy, _ => true))
                independent.Request(other, Guid.NewGuid(), "reason", "client-b", Guid.NewGuid(), sharedForeignOtherClientCsr, now);
            var ambiguous = Path.Combine(root, "ambiguous.jsonl");
            File.WriteAllText(ambiguous, File.ReadAllText(path) + File.ReadAllText(legacy));
            Reject(() => { using var invalid = new UpdateEnrollmentStore(ambiguous, _ => true); }, "Journal historique ambigu accepté");
            using (var denied = new UpdateEnrollmentStore(Path.Combine(root, "denied.jsonl"), _ => false))
            {
                var id = Guid.NewGuid(); denied.Request(actor, Guid.NewGuid(), "reason", "client-a", id, csr, now);
                Reject(() => denied.Approve(actor, Guid.NewGuid(), "reason", id, cert, now), "Chaîne non approuvée acceptée");
            }
        }
        finally { Directory.Delete(root, true); }
        Console.WriteLine("Enrôlement updater : possession, identité, refus, expiration, révocation, rejeu et reprise vérifiés localement.");
    }
}
