using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

public static class GroupDeliveryTests
{
    private sealed class Signer(ECDsa key) : IUpdateOrderSigner
    {
        public SignedUpdateCatalog Sign(UpdateCatalog catalog, UpdateRollout rollout, string client, long installedSequence,
            long orderSequence, Guid deploymentId, Uri packageUri, DateTimeOffset now, DateTimeOffset expiresAt) =>
            UpdateAuthority.CreateDeployment(catalog, rollout, client, installedSequence, orderSequence, deploymentId, packageUri, now, expiresAt, key);
        public void Dispose() { }
    }
    public static void Run()
    {
        static void Check(bool value, string message) { if (!value) throw new Exception(message); }
        static void Reject(Action action, string message) { try { action(); } catch (Exception e) when (e is InvalidDataException or PublicationPolicyUnavailableException) { return; } throw new Exception(message); }
        var dir = Path.Combine(Path.GetTempPath(), "kvp-group-delivery-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(dir);
        using var catalogKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var packageKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow; var actor = new Principal("admin", "admin", "org-a");
        SignedUpdateCatalog Sign<T>(T value, ECDsa key) {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(value, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            return new(Convert.ToBase64String(bytes), Convert.ToBase64String(key.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
        }
        var content = Encoding.UTF8.GetBytes("fixture sans MSI"); var digest = SHA256.HashData(content);
        var package = new UpdatePackage("0.1.2", 1, Convert.ToHexStringLower(digest), content.Length, Convert.ToBase64String(packageKey.SignHash(digest, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)), false);
        var catalog = new UpdateCatalog("org-a", 1, now.AddHours(1), [package]);
        var origin = new Uri("https://updates.example:5443/");
        try {
            using var state = new LabState(Path.Combine(dir, "audit.jsonl"), validateUpdateClientCertificate: _ => true);
            string Enroll(string client) {
                using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                var request = new CertificateRequest("CN=fixture", key, HashAlgorithmName.SHA256);
                var san = new SubjectAlternativeNameBuilder(); san.AddUri(new Uri($"urn:kermaria:update:LAB_ONLY:org-a:{client}"));
                request.CertificateExtensions.Add(san.Build()); request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.2") }, false));
                using var cert = request.CreateSelfSigned(now.AddMinutes(-1), now.AddHours(1)); var id = Guid.NewGuid();
                state.UpdateEnrollments.Request(actor, Guid.NewGuid(), "reason", client, id, request.CreateSigningRequest(), now);
                state.UpdateEnrollments.Approve(actor, Guid.NewGuid(), "reason", id, cert.RawData, now);
                return Convert.ToHexStringLower(SHA256.HashData(cert.RawData));
            }
            var a = Enroll("client-a"); var b = Enroll("client-b");
            var groups = new UpdateGroupPolicy("kermaria-update-groups-v1", "org-a", 1, now.AddMinutes(12), [new("pilotes", ["client-a", "client-b"])]);
            var policy = new UpdateMachinePolicy("kermaria-update-machine-policy-v1", "org-a", 1, now.AddMinutes(12), [new("client-a", a), new("client-b", b)]);
            var groupIdempotency = Guid.NewGuid(); var planId = Guid.NewGuid(); var nextId = Guid.NewGuid();
            Action<string, FileStream, string> authenticode = (_, _, _) => { };
            using (var store = new UpdateStore(dir, catalogKey, packageKey, true, null, null, new string('c', 64), authenticode))
            using (var journal = new UpdateMachineJournal(dir, catalogKey, true, _ => { }, _ => { })) {
                store.StoreCatalog(actor, Guid.NewGuid(), UpdateAuthority.Sign(catalog, catalogKey, now), now);
                store.StoreMachinePolicy(actor, Guid.NewGuid(), Sign(policy, catalogKey), now);
                Reject(() => store.StoreGroupPolicy(actor, Guid.NewGuid(), Sign(groups, otherKey), now), "Signature étrangère acceptée");
                Reject(() => store.StoreGroupPolicy(actor, Guid.NewGuid(), Sign(groups with { Organization = "org-b" }, catalogKey), now), "Organisation étrangère acceptée");
                Check(store.StoreGroupPolicy(actor, groupIdempotency, Sign(groups, catalogKey), now), "Politique non enregistrée");
                // ECDSA signatures vary: replay requires the exact signed envelope.
                var saved = store.Audit("org-a").Single(e => e.Operation == "group-policy").Catalog!;
                Check(!store.StoreGroupPolicy(actor, groupIdempotency, saved, now), "Rejeu de politique refusé");
                using (var source = new MemoryStream(content)) store.StorePackage(actor, Guid.NewGuid(), package.Version, source, now);
                store.ApprovePackage(actor, Guid.NewGuid(), package.Version, 1, now);
                store.PublishPackage(actor, Guid.NewGuid(), package.Version, 1, TimeProvider.System);
                var individualId = Guid.NewGuid();
                store.StoreRollout(actor, individualId, new("org-a", package.Version, ["client-c"], now.AddMinutes(-1), 1, 1), now);
                Reject(() => store.CloseGroupRollout(actor, Guid.NewGuid(), individualId, now), "Plan individuel clôturé par la route de groupe");
                bool Plan(Guid id, string group, long revision) => store.StoreAuthorizedGroupRollout(actor, id, package.Version, group, revision, now.AddMinutes(-1), 2, 1, state, TimeProvider.System, 1, null, journal);
                Check(Plan(planId, "pilotes", 1) && !Plan(planId, "pilotes", 1), "Idempotence du plan invalide");
                Reject(() => Plan(planId, "absent", 1), "Rejeu avec autre groupe admis");
                var delivery = new MachineUpdateDelivery(store, journal, _ => new Signer(catalogKey));
                Check(delivery.Poll(state, "org-a", "client-a", a, origin, now) is not null, "Ordre de groupe absent");
                using (var file = delivery.OpenPackage(state, "org-a", "client-a", a, origin, 1, package.Version, package.Sha256, now)) Check(file.Length == content.Length, "Paquet absent");
                store.StoreGroupPolicy(actor, Guid.NewGuid(), Sign(groups with { Revision = 2 }, catalogKey), now);
                Check(delivery.Poll(state, "org-a", "client-a", a, origin, now) is not null, "Renouvellement sans changement suspend le plan");
                store.StoreGroupPolicy(actor, Guid.NewGuid(), Sign(groups with { Revision = 3, Groups = [new("pilotes", ["client-b"])] }, catalogKey), now);
                Reject(() => delivery.Poll(state, "org-a", "client-b", b, origin, now), "Poll après changement de groupe admis");
                Reject(() => delivery.OpenPackage(state, "org-a", "client-a", a, origin, 1, package.Version, package.Sha256, now).Dispose(), "Téléchargement après changement admis");
                var closeKey = Guid.NewGuid();
                Reject(() => store.CloseGroupRollout(actor with { Organization = "org-b" }, Guid.NewGuid(), planId, now), "Clôture inter-organisation acceptée");
                Check(store.CloseGroupRollout(actor, closeKey, planId, now) && !store.CloseGroupRollout(actor, closeKey, planId, now), "Clôture ou rejeu invalide");
                Reject(() => store.CloseGroupRollout(actor, Guid.NewGuid(), planId, now), "Seconde clôture acceptée");
                Reject(() => store.CloseGroupRollout(actor, closeKey, Guid.NewGuid(), now), "Collision d'idempotence acceptée");
                Reject(() => delivery.Poll(state, "org-a", "client-a", a, origin, now), "Ancien ordre remis après clôture");
                Reject(() => delivery.OpenPackage(state, "org-a", "client-a", a, origin, 1, package.Version, package.Sha256, now).Dispose(), "Ancien paquet servi après clôture");
                Check(Plan(nextId, "pilotes", 3), "Nouveau plan du groupe refusé après clôture");
                Check(delivery.Poll(state, "org-a", "client-b", b, origin, now) is not null, "Nouveau plan sans ordre");
                var issuedA = journal.Read("org-a").Single(e => e.Kind == "issued" && e.Binding.ClientId == "client-a").Binding;
                var resultId = Guid.NewGuid().ToString("D");
                var result = JsonSerializer.SerializeToUtf8Bytes(new UpdateMachineResult(issuedA.DeploymentId, issuedA.Sequence, resultId, "installed", issuedA.Version), new JsonSerializerOptions(JsonSerializerDefaults.Web));
                Check(store.RecordAuthorizedResult(journal, "org-a", "client-a", a, result, resultId, now), "Résultat de l'ordre clôturé perdu");
                store.StoreGroupPolicy(actor, Guid.NewGuid(), Sign(groups with { Revision = 4 }, catalogKey), now);
                Check(delivery.Poll(state, "org-a", "client-a", a, origin, now) is null, "Ancien plan réactivé après rétablissement du groupe");
                Reject(() => Plan(Guid.NewGuid(), "pilotes", 4), "Nouveau plan avec ordre en attente accepté");
            }
            using (var fallback = new UpdateStore(dir, catalogKey, packageKey, false, null, null, new string('c', 64), authenticode, groupRollback: true))
            using (var journal = new UpdateMachineJournal(dir, catalogKey, false, _ => { }, _ => { })) {
                var delivery = new MachineUpdateDelivery(fallback, journal, _ => new Signer(catalogKey));
                try { delivery.Poll(state, "org-a", "client-b", b, origin, now); throw new Exception("Poll de groupe admis en repli"); }
                catch (InvalidDataException e) when (e.Message == "Livraison de groupe suspendue en repli.") { }
                try { delivery.OpenPackage(state, "org-a", "client-b", b, origin, 1, package.Version, package.Sha256, now).Dispose(); throw new Exception("Téléchargement de groupe admis en repli"); }
                catch (InvalidDataException e) when (e.Message == "Livraison de groupe suspendue en repli.") { }
                Reject(() => fallback.StoreAuthorizedGroupRollout(actor, Guid.NewGuid(), package.Version, "pilotes", 4, now, 1, 1, state, TimeProvider.System, 1, null, journal), "Plan de groupe admis en repli");
                Check(fallback.CloseGroupRollout(actor, Guid.NewGuid(), nextId, now), "Clôture en repli refusée");
                Check(journal.Read("org-a").Any(e => e.Kind == "result" && e.Binding.ClientId == "client-a"), "Résultat perdu en repli");
            }
            using (var reopened = new UpdateStore(dir, catalogKey, packageKey, false, null, null, new string('c', 64), authenticode))
            using (var journal = new UpdateMachineJournal(dir, catalogKey, false, _ => { }, _ => { })) {
                Check(reopened.ReadGroupPolicy("org-a", now).Revision == 4, "Révision non persistée");
                Check(reopened.Audit("org-a").Single(e => e.Operation == "rollout" && e.Key == planId).Group == new UpdateGroupBinding("pilotes", 1) &&
                    reopened.Audit("org-a").Any(e => e.Operation == "group-rollout.close" && e.ClosedRolloutId == planId) &&
                    reopened.Audit("org-a").Any(e => e.Operation == "group-rollout.close" && e.ClosedRolloutId == nextId),
                    "Plan ou clôture non persisté");
                var delivery = new MachineUpdateDelivery(reopened, journal, _ => new Signer(catalogKey));
                Check(delivery.Poll(state, "org-a", "client-a", a, origin, now) is null, "Ancien groupe admis après reprise");
                Reject(() => delivery.OpenPackage(state, "org-a", "client-a", a, origin, 1, package.Version, package.Sha256, now).Dispose(), "Téléchargement admis après reprise");
                Reject(() => reopened.ReadGroupPolicy("org-b", now), "Groupes exposés à une autre organisation");
                Check(journal.Read("org-a").Any(e => e.Kind == "result" && e.Binding.ClientId == "client-a"), "Résultat effacé par la clôture");
            }
        } finally { Directory.Delete(dir, true); }
        Console.WriteLine("Groupes updater : stockage, livraison, révocation et reprise vérifiés sur fixtures.");
    }
}
