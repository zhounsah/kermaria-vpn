using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

public static class MachineUpdateDeliveryTests
{
    private sealed class FixtureSigner(ECDsa key) : IUpdateOrderSigner
    {
        public SignedUpdateCatalog Sign(UpdateCatalog catalog, UpdateRollout rollout, string client, long installedSequence,
            long orderSequence, Guid deploymentId, Uri packageUri, DateTimeOffset now, DateTimeOffset expiresAt)
            => UpdateAuthority.CreateDeployment(catalog, rollout, client, installedSequence, orderSequence,
                deploymentId, packageUri, now, expiresAt, key);
        public void Dispose() { }
    }

    public static void Run()
    {
        static void Check(bool value, string message) { if (!value) throw new Exception(message); }
        static void Reject(Action action, string message)
        {
            try { action(); }
            catch (Exception e) when (e is InvalidDataException or MachineAuthorizationDeniedException or IOException or CryptographicException) { return; }
            throw new Exception(message);
        }
        var dir = Path.Combine(Path.GetTempPath(), "kvp-delivery-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        using var catalogKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var packageKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow;
        var content = Encoding.UTF8.GetBytes("fixture de paquet, sans MSI");
        var digest = SHA256.HashData(content);
        var package = new UpdatePackage("0.1.2", 2, Convert.ToHexStringLower(digest), content.Length,
            Convert.ToBase64String(packageKey.SignHash(digest, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)), false);
        var catalog = new UpdateCatalog("org-lab", 1, now.AddHours(2), [package]);
        var plan = new UpdateRollout("org-lab", package.Version, ["client-a", "client-b"], now.AddMinutes(-1), 1, 30);
        var actor = new Principal("lab-admin", "admin", "org-lab");
        string thumbA; string thumbB;
        var origin = new Uri("https://198.18.10.1:5443/");
        Action<string> checkDir = p => { if (!Directory.Exists(p)) throw new InvalidDataException("Dossier absent."); };
        Action<string> checkFile = p => { if (!File.Exists(p)) throw new InvalidDataException("Fichier absent."); };
        Action<string, FileStream, string> authenticodeDouble = (_, file, pin) => {
            if (pin != new string('c', 64) || file.Length != content.Length) throw new InvalidDataException("Signature de fixture refusée.");
        };
        SignedUpdateCatalog SignPolicy(UpdateMachinePolicy policy)
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(policy, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            return new(Convert.ToBase64String(bytes), Convert.ToBase64String(catalogKey.SignData(bytes,
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
        }
        try
        {
            using var state = new LabState(Path.Combine(dir, "audit.jsonl"), validateUpdateClientCertificate: _ => true);
            string Enroll(string client)
            {
                using var clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                var request = new CertificateRequest("CN=Update Fixture", clientKey, HashAlgorithmName.SHA256);
                var san = new SubjectAlternativeNameBuilder(); san.AddUri(new Uri($"urn:kermaria:update:LAB_ONLY:org-lab:{client}"));
                request.CertificateExtensions.Add(san.Build());
                request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
                using var cert = request.CreateSelfSigned(now.AddMinutes(-1), now.AddHours(2));
                var id = Guid.NewGuid();
                state.UpdateEnrollments.Request(actor, Guid.NewGuid(), "reason", client, id, request.CreateSigningRequest(), now);
                state.UpdateEnrollments.Approve(actor, Guid.NewGuid(), "reason", id, cert.RawData, now);
                return Convert.ToHexStringLower(SHA256.HashData(cert.RawData));
            }
            thumbA = Enroll("client-a"); thumbB = Enroll("client-b");
            SignedUpdateCatalog? first, retry, renewedRetry;
            using (var store = new UpdateStore(dir, catalogKey, packageKey, true, checkDir, checkFile,
                new string('c', 64), authenticodeDouble))
            using (var journal = new UpdateMachineJournal(dir, catalogKey, true, checkDir, checkFile))
            {
                var delivery = new MachineUpdateDelivery(store, journal, _ => new FixtureSigner(catalogKey));
                Reject(() => delivery.Poll(state, "org-lab", "client-a", thumbA, origin, now), "Catalogue absent accepté.");
                store.StoreCatalog(actor, Guid.NewGuid(), UpdateAuthority.Sign(catalog, catalogKey, now), now);
                Reject(() => delivery.Poll(state, "org-lab", "client-a", thumbA, origin, now), "Politique absente acceptée.");
                var policy = new UpdateMachinePolicy("kermaria-update-machine-policy-v1", "org-lab", 1, now.AddMinutes(12),
                    [new("client-a", thumbA), new("client-b", thumbB)]);
                store.StoreMachinePolicy(actor, Guid.NewGuid(), SignPolicy(policy), now);
                Reject(() => delivery.Poll(state, "org-lab", "client-a", new string('d', 64), origin, now), "Pin étranger accepté.");
                Check(delivery.Poll(state, "org-lab", "client-a", thumbA, origin, now) is null, "Poll sans plan non vide.");
                using (var stream = new MemoryStream(content)) store.StorePackage(actor, Guid.NewGuid(), package.Version, stream, now);
                store.ApprovePackage(actor, Guid.NewGuid(), package.Version, 1, now);
                store.StoreAuthorizedRollout(actor, Guid.NewGuid(), plan, state, TimeProvider.System, 1, null);
                Reject(() => delivery.Poll(state, "org-lab", "client-a", thumbA, origin, now), "Ordre sans publication accepté.");
                store.PublishPackage(actor, Guid.NewGuid(), package.Version, 1, TimeProvider.System);
                Check(delivery.Poll(state, "org-lab", "client-b", thumbB, origin, now) is null, "Lot planifié trop tôt remis.");
                var unavailableSigner = new MachineUpdateDelivery(store, journal, _ => throw new InvalidDataException("Signataire absent."));
                Reject(() => unavailableSigner.Poll(state, "org-lab", "client-a", thumbA, origin, now), "Signataire absent accepté.");
                first = delivery.Poll(state, "org-lab", "client-a", thumbA, origin, now);
                Check(first is not null && journal.Read("org-lab").Count(e => e.Kind == "issued") == 1, "Ordre non durable.");
                Check(delivery.Poll(state, "org-lab", "client-a", thumbA, origin, now) == first, "Rejeu de poll différent.");
                using (var file = delivery.OpenPackage(state, "org-lab", "client-a", thumbA, origin, 1, package.Version, package.Sha256, now))
                {
                    using var output = new MemoryStream(); file.CopyTo(output);
                    Check(output.ToArray().SequenceEqual(content), "Contenu du paquet incorrect.");
                }
                Reject(() => delivery.OpenPackage(state, "org-lab", "client-b", thumbB, origin, 1, package.Version, package.Sha256, now).Dispose(), "Autre cible servie.");
                Reject(() => delivery.OpenPackage(state, "org-lab", "client-a", thumbA, origin, 1, package.Version, new string('d', 64), now).Dispose(), "Empreinte étrangère servie.");
                var afterOrderExpiry = now.AddMinutes(11);
                retry = delivery.Poll(state, "org-lab", "client-a", thumbA, origin, afterOrderExpiry);
                var retryIssued = journal.Read("org-lab").Where(e => e.Kind == "issued").OrderBy(e => e.Binding.Sequence).ToArray();
                Check(retry is not null && retry != first && retryIssued.Length == 2 &&
                    retryIssued[0].Binding.Sequence == package.Sequence && retryIssued[1].Binding.Sequence == package.Sequence + 1 &&
                    retryIssued[0].Binding.DeploymentId != retryIssued[1].Binding.DeploymentId,
                    "Ordre expiré non remplacé par une tentative durable et croissante.");
                Check(delivery.Poll(state, "org-lab", "client-a", thumbA, origin, afterOrderExpiry) == retry,
                    "Nouvelle tentative non remise à l'identique.");
                using (var file = delivery.OpenPackage(state, "org-lab", "client-a", thumbA, origin, 1, package.Version, package.Sha256, afterOrderExpiry))
                    Check(file.Length == content.Length, "Nouvelle tentative sans paquet.");
                Check(delivery.Poll(state, "org-lab", "client-b", thumbB, origin, afterOrderExpiry) is null,
                    "Client sans ordre préalable bloqué avant son lot planifié.");
                var afterPolicyRenewal = now.AddMinutes(13);
                var nextPolicy = new UpdateMachinePolicy("kermaria-update-machine-policy-v1", "org-lab", 2,
                    afterPolicyRenewal.AddMinutes(12), [new("client-a", thumbA), new("client-b", thumbB)]);
                store.StoreMachinePolicy(actor, Guid.NewGuid(), SignPolicy(nextPolicy), afterPolicyRenewal);
                renewedRetry = delivery.Poll(state, "org-lab", "client-a", thumbA, origin, afterPolicyRenewal);
                var renewedIssued = journal.Read("org-lab").Where(e => e.Kind == "issued").OrderBy(e => e.Binding.Sequence).ToArray();
                Check(renewedRetry is not null && renewedRetry != retry && renewedIssued.Length == 3 &&
                    renewedIssued[2].Binding.Sequence == package.Sequence + 2,
                    "Nouvelle tentative après renouvellement de politique refusée.");
                Check(delivery.Poll(state, "org-lab", "client-a", thumbA, origin, afterPolicyRenewal) == renewedRetry,
                    "Ordre après renouvellement non stable.");
                var packagePath = Path.Combine(dir, "package-" + package.Sha256 + ".bin");
                File.WriteAllBytes(packagePath, Encoding.UTF8.GetBytes("contenu altéré"));
                Reject(() => delivery.Poll(state, "org-lab", "client-a", thumbA, origin, now), "Ordre remis avec paquet altéré.");
                Reject(() => delivery.OpenPackage(state, "org-lab", "client-a", thumbA, origin, 1, package.Version, package.Sha256, now).Dispose(), "Paquet altéré servi.");
                File.WriteAllBytes(packagePath, content);
            }
            using (var reopened = new UpdateStore(dir, catalogKey, packageKey, false, checkDir, checkFile,
                new string('c', 64), authenticodeDouble))
            using (var journal = new UpdateMachineJournal(dir, catalogKey, false, checkDir, checkFile))
            {
                var delivery = new MachineUpdateDelivery(reopened, journal, _ => new FixtureSigner(catalogKey));
                var retryTime = now.AddMinutes(13);
                Check(delivery.Poll(state, "org-lab", "client-a", thumbA, origin, retryTime) == renewedRetry &&
                    journal.Read("org-lab").Count(e => e.Kind == "issued") == 3, "Nouvelle tentative perdue ou doublée après reprise.");
                var revoked = catalog with { Revision = 2, Packages = [package with { Revoked = true }] };
                reopened.StoreCatalog(actor, Guid.NewGuid(), UpdateAuthority.Sign(revoked, catalogKey, retryTime), retryTime);
                Reject(() => delivery.Poll(state, "org-lab", "client-a", thumbA, origin, retryTime), "Ordre actif remis après révocation.");
                Reject(() => delivery.OpenPackage(state, "org-lab", "client-a", thumbA, origin, 1, package.Version, package.Sha256, retryTime).Dispose(), "Paquet révoqué servi.");
                // The first attempt may have completed just before its result was delivered.
                // A late result must close the replacement attempt for this same package.
                var issued = journal.Read("org-lab").Where(e => e.Kind == "issued").OrderBy(e => e.Binding.Sequence).First().Binding;
                var resultId = Guid.NewGuid().ToString("D");
                var result = JsonSerializer.SerializeToUtf8Bytes(new UpdateMachineResult(issued.DeploymentId, issued.Sequence,
                    resultId, "installed", issued.Version), new JsonSerializerOptions(JsonSerializerDefaults.Web));
                Check(reopened.RecordAuthorizedResult(journal, "org-lab", "client-a", thumbA, result, resultId, retryTime), "Résultat non enregistré.");
                Check(delivery.Poll(state, "org-lab", "client-a", thumbA, origin, retryTime) is null, "Résultat tardif de l'ancien ordre non appliqué à la nouvelle tentative.");
                Reject(() => delivery.OpenPackage(state, "org-lab", "client-a", thumbA, origin, 1, package.Version, package.Sha256, retryTime).Dispose(), "Paquet après résultat servi.");
                Check(delivery.Poll(state, "org-lab", "client-a", thumbA, origin, retryTime) is null, "Ordre après révocation remis.");
                Reject(() => delivery.Poll(state, "org-lab", "client-a", thumbA, origin, now.AddMinutes(26)), "Politique expirée acceptée.");
                var afterCatalogExpiry = now.AddHours(3);
                var renewedPolicy = new UpdateMachinePolicy("kermaria-update-machine-policy-v1", "org-lab", 3,
                    afterCatalogExpiry.AddMinutes(10), [new("client-a", thumbA), new("client-b", thumbB)]);
                reopened.StoreMachinePolicy(actor, Guid.NewGuid(), SignPolicy(renewedPolicy), afterCatalogExpiry);
                Reject(() => delivery.Poll(state, "org-lab", "client-a", thumbA, origin, afterCatalogExpiry), "Catalogue expiré accepté.");
                var statePath = Path.Combine(dir, "machine-orders.v1.json");
                File.AppendAllText(statePath, " ");
                Reject(() => journal.Read("org-lab"), "Journal altéré accepté.");
                File.AppendAllText(Path.Combine(dir, "update-store.v1.json"), " ");
                Reject(() => reopened.Status("org-lab", now), "Magasin altéré accepté.");
            }
        }
        finally { Directory.Delete(dir, true); }
        Console.WriteLine("MachineUpdateDelivery : émission, remise, rejeu, téléchargement, révocation et refus vérifiés localement.");
    }
}
