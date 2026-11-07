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
            var groupIdempotency = Guid.NewGuid(); var planId = Guid.NewGuid();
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
                store.StoreGroupPolicy(actor, Guid.NewGuid(), Sign(groups with { Revision = 4 }, catalogKey), now);
                Reject(() => delivery.Poll(state, "org-a", "client-a", a, origin, now), "Ancien plan réactivé après rétablissement du groupe");
            }
            using (var reopened = new UpdateStore(dir, catalogKey, packageKey, false, null, null, new string('c', 64), authenticode))
            using (var journal = new UpdateMachineJournal(dir, catalogKey, false, _ => { }, _ => { })) {
                Check(reopened.ReadGroupPolicy("org-a", now).Revision == 4, "Révision non persistée");
                Check(reopened.Audit("org-a").Single(e => e.Operation == "rollout").Group == new UpdateGroupBinding("pilotes", 1), "Liaison non persistée");
                var delivery = new MachineUpdateDelivery(reopened, journal, _ => new Signer(catalogKey));
                Reject(() => delivery.Poll(state, "org-a", "client-a", a, origin, now), "Ancien groupe admis après reprise");
                Reject(() => delivery.OpenPackage(state, "org-a", "client-a", a, origin, 1, package.Version, package.Sha256, now).Dispose(), "Téléchargement admis après reprise");
                Reject(() => reopened.ReadGroupPolicy("org-b", now), "Groupes exposés à une autre organisation");
            }
        } finally { Directory.Delete(dir, true); }
        Console.WriteLine("Groupes updater : stockage, livraison, révocation et reprise vérifiés sur fixtures.");
    }
}
