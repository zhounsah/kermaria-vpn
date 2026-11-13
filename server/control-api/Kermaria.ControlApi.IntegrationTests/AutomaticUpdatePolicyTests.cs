using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

public static class AutomaticUpdatePolicyTests
{
    private sealed class Signer(ECDsa key) : IUpdateOrderSigner
    {
        public SignedUpdateCatalog Sign(UpdateCatalog catalog, UpdateRollout plan, string client, long installed, long sequence,
            Guid id, Uri uri, DateTimeOffset now, DateTimeOffset expiry) =>
            UpdateAuthority.CreateDeployment(catalog, plan, client, installed, sequence, id, uri, now, expiry, key);
        public void Dispose() { }
    }
    public static void Run()
    {
        static void Check(bool value, string message) { if (!value) throw new Exception(message); }
        static void Reject(Action action, string message) {
            try { action(); } catch (Exception e) when (e is InvalidDataException or MachineAuthorizationDeniedException or PublicationPolicyUnavailableException) { return; }
            throw new Exception(message);
        }
        var dir = Path.Combine(Path.GetTempPath(), "kvp-auto-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(dir);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var packageKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow;
        var content = Encoding.UTF8.GetBytes("fixture sans MSI"); var digest = SHA256.HashData(content);
        var package = new UpdatePackage("0.2.0", 4, Convert.ToHexStringLower(digest), content.Length,
            Convert.ToBase64String(packageKey.SignHash(digest, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)), false);
        var catalog = new UpdateCatalog("org-lab", 1, now.AddHours(2), [package]);
        var actor = new Principal("admin", "admin", "org-lab");
        using var clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Update Fixture", clientKey, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder(); san.AddUri(new Uri("urn:kermaria:update:LAB_ONLY:org-lab:client-a"));
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
        using var clientCert = request.CreateSelfSigned(now.AddMinutes(-1), now.AddHours(2));
        var cert = Convert.ToHexStringLower(SHA256.HashData(clientCert.RawData));
        var origin = new Uri("https://198.18.10.1:5443/");
        Action<string> dirGuard = path => { if (!Directory.Exists(path)) throw new InvalidDataException(); };
        Action<string> fileGuard = path => { if (!File.Exists(path)) throw new InvalidDataException(); };
        Action<string, FileStream, string> authenticode = (_, _, _) => { };
        var policy = new AutomaticUpdatePolicy(true, 1, package.Version, ["client-a"], now.AddMinutes(5));
        try {
            using var state = new LabState(Path.Combine(dir, "audit.jsonl"), validateUpdateClientCertificate: _ => true);
            var enrollment = Guid.NewGuid();
            state.UpdateEnrollments.Request(actor, Guid.NewGuid(), "reason", "client-a", enrollment, request.CreateSigningRequest(), now);
            state.UpdateEnrollments.Approve(actor, Guid.NewGuid(), "reason", enrollment, clientCert.RawData, now);
            using var inventory = new MachineInventoryStore(dir, true, dirGuard, fileGuard);
            SignedUpdateCatalog? first;
            using (var store = new UpdateStore(dir, key, packageKey, true, dirGuard, fileGuard, new string('c', 64), authenticode))
            using (var journal = new UpdateMachineJournal(dir, key, true, dirGuard, fileGuard)) {
                var delivery = new MachineUpdateDelivery(store, journal, _ => new Signer(key), inventory);
                store.StoreCatalog(actor, Guid.NewGuid(), UpdateAuthority.Sign(catalog, key, now), now);
                var machine = new UpdateMachinePolicy("kermaria-update-machine-policy-v1", "org-lab", 1, now.AddMinutes(10), [new("client-a", cert)]);
                var bytes = JsonSerializer.SerializeToUtf8Bytes(machine, new JsonSerializerOptions(JsonSerializerDefaults.Web));
                var envelope = new SignedUpdateCatalog(Convert.ToBase64String(bytes), Convert.ToBase64String(key.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
                store.StoreMachinePolicy(actor, Guid.NewGuid(), envelope, now);
                using (var stream = new MemoryStream(content)) store.StorePackage(actor, Guid.NewGuid(), package.Version, stream, now);
                store.ApprovePackage(actor, Guid.NewGuid(), package.Version, 1, now);
                Reject(() => store.StoreAutomaticPolicy(actor, Guid.NewGuid(), policy, state, TimeProvider.System, null), "Politique sans publication acceptée");
                store.PublishPackage(actor, Guid.NewGuid(), package.Version, 1, TimeProvider.System);
                Check(delivery.Poll(state, "org-lab", "client-a", cert, origin, now) is null, "Publication seule déclenche un ordre");
                Reject(() => store.StoreAutomaticPolicy(actor, Guid.NewGuid(), policy with { Clients = ["client-b"] }, state, TimeProvider.System, null), "Cible non autorisée acceptée");
                var id = Guid.NewGuid();
                Check(store.StoreAutomaticPolicy(actor, id, policy, state, TimeProvider.System, null), "Politique non stockée");
                Check(!store.StoreAutomaticPolicy(actor, id, policy, state, TimeProvider.System, null), "Rejeu non idempotent");
                Reject(() => store.StoreAutomaticPolicy(actor, id, policy with { ExpiresAt = now.AddMinutes(30) }, state, TimeProvider.System, null), "Collision acceptée");
                Reject(() => delivery.Poll(state, "org-lab", "client-a", cert, origin, now), "Inventaire absent accepté");
                var product = Guid.NewGuid().ToString("B").ToUpperInvariant();
                inventory.Record("org-lab", "client-a", cert, Guid.NewGuid().ToString("D"), new("0.1.0", product, 1), now.AddHours(-25));
                Reject(() => delivery.Poll(state, "org-lab", "client-a", cert, origin, now), "Inventaire périmé accepté");
                inventory.Record("org-lab", "client-a", cert, Guid.NewGuid().ToString("D"), new("0.2.0", product, 2), now.AddMinutes(-3));
                Check(delivery.Poll(state, "org-lab", "client-a", cert, origin, now) is null, "Version identique émise");
                inventory.Record("org-lab", "client-a", cert, Guid.NewGuid().ToString("D"), new("0.3.0", product, 3), now.AddMinutes(-2));
                Reject(() => delivery.Poll(state, "org-lab", "client-a", cert, origin, now), "Version inférieure émise");
                inventory.Record("org-lab", "client-a", cert, Guid.NewGuid().ToString("D"), new("0.1.0", product, 4), now.AddMinutes(-1));
                Reject(() => delivery.Poll(state, "org-lab", "client-a", new string('b', 64), origin, now), "Certificat étranger accepté");
                first = delivery.Poll(state, "org-lab", "client-a", cert, origin, now);
                Check(first is not null && delivery.Poll(state, "org-lab", "client-a", cert, origin, now) == first, "Ordre automatique non durable");
                var wire = JsonSerializer.SerializeToUtf8Bytes(first, new JsonSerializerOptions(JsonSerializerDefaults.Web));
                var clientOrder = Kermaria.Update.UpdateMetadata.Verify(wire, key, "client-a", 0, now, origin);
                Check(clientOrder.Version == package.Version && clientOrder.PackageSequence == package.Sequence &&
                    clientOrder.Package.Sha256 == package.Sha256, "Ordre automatique incompatible avec le client");
                Kermaria.Update.PackageDigest.VerifyAsync(new MemoryStream(content), clientOrder.Package, packageKey,
                    CancellationToken.None).GetAwaiter().GetResult();
                Reject(() => Kermaria.Update.UpdateMetadata.Verify(wire, key, "client-b", 0, now, origin),
                    "Client étranger accepte l'ordre automatique");
                using (var order = JsonDocument.Parse(Convert.FromBase64String(first!.Payload)))
                    Check(order.RootElement.GetProperty("expiresAt").GetDateTimeOffset() <= policy.ExpiresAt, "Ordre dépasse la politique");
                Reject(() => delivery.Poll(state, "org-lab", "client-a", cert, origin, now.AddMinutes(6)), "Politique expirée acceptée");
                using var file = delivery.OpenPackage(state, "org-lab", "client-a", cert, origin, 1, package.Version, package.Sha256, now);
                Check(file.Length == content.Length, "Paquet automatique absent");
            }
            using (var store = new UpdateStore(dir, key, packageKey, false, dirGuard, fileGuard, new string('c', 64), authenticode))
            using (var journal = new UpdateMachineJournal(dir, key, false, dirGuard, fileGuard)) {
                var delivery = new MachineUpdateDelivery(store, journal, _ => new Signer(key), inventory);
                Check(delivery.Poll(state, "org-lab", "client-a", cert, origin, now) == first, "Reprise automatique incorrecte");
                store.StoreAutomaticPolicy(actor, Guid.NewGuid(), new(false, 0, "", [], DateTimeOffset.MinValue), state, TimeProvider.System, null);
                Reject(() => delivery.Poll(state, "org-lab", "client-a", cert, origin, now), "Ordre actif remis après désactivation");
                Reject(() => delivery.OpenPackage(state, "org-lab", "client-a", cert, origin, 1, package.Version, package.Sha256, now).Dispose(), "Paquet servi après désactivation");
                var targeted = new UpdateRollout("org-lab", package.Version, ["client-a"], now, 1, 1);
                Reject(() => store.StoreAuthorizedRollout(actor, Guid.NewGuid(), targeted, state, TimeProvider.System, 1, null, journal), "Transition ciblée avec ordre automatique actif acceptée");
                var revoked = catalog with { Revision = 2, Packages = [package with { Revoked = true }] };
                store.StoreCatalog(actor, Guid.NewGuid(), UpdateAuthority.Sign(revoked, key, now), now);
                Reject(() => store.StoreAutomaticPolicy(actor, Guid.NewGuid(), policy with { CatalogRevision = 2 }, state, TimeProvider.System, null), "Version révoquée acceptée");
            }
        } finally { Directory.Delete(dir, true); }
        Console.WriteLine("Politique automatique : publication explicite, identité, inventaire, anti-rollback, reprise et désactivation vérifiés sur fixtures.");
    }
}
