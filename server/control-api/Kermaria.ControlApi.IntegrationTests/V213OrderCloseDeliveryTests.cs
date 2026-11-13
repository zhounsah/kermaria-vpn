using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

public static class V213OrderCloseDeliveryTests
{
    private sealed class FixtureSigner(ECDsa key) : IUpdateOrderSigner
    {
        public SignedUpdateCatalog Sign(UpdateCatalog catalog, UpdateRollout rollout, string client, long installedSequence,
            long orderSequence, Guid deploymentId, Uri packageUri, DateTimeOffset now, DateTimeOffset expiresAt) =>
            UpdateAuthority.CreateDeployment(catalog, rollout, client, installedSequence, orderSequence, deploymentId, packageUri, now, expiresAt, key);
        public void Dispose() { }
    }

    private sealed class FixtureClock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    public static void Run()
    {
        static void Check(bool condition, string message) { if (!condition) throw new InvalidOperationException(message); }
        var dir = Path.Combine(Path.GetTempPath(), "kvp-v213-delivery-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            using var orderKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var packageKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var now = DateTimeOffset.UtcNow;
            var clock = new FixtureClock(now);
            var actor = new Principal("lab-admin", "admin", "org-lab");
            const string client = "client-a";
            var origin = new Uri("https://updates.example/");
            var request = new CertificateRequest("CN=Update Fixture", clientKey, HashAlgorithmName.SHA256);
            var san = new SubjectAlternativeNameBuilder(); san.AddUri(new Uri("urn:kermaria:update:LAB_ONLY:org-lab:client-a"));
            request.CertificateExtensions.Add(san.Build());
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
            using var certificate = request.CreateSelfSigned(now.AddMinutes(-1), now.AddHours(2));
            var thumb = Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));
            using var state = new LabState(Path.Combine(dir, "audit.jsonl"), validateUpdateClientCertificate: _ => true);
            var enrollment = Guid.NewGuid();
            state.UpdateEnrollments.Request(actor, Guid.NewGuid(), "reason", client, enrollment, request.CreateSigningRequest(), now);
            state.UpdateEnrollments.Approve(actor, Guid.NewGuid(), "reason", enrollment, certificate.RawData, now);
            Action<string> checkDirectory = p => { if (!Directory.Exists(p)) throw new InvalidDataException(); };
            Action<string> checkFile = p => { if (!File.Exists(p)) throw new InvalidDataException(); };
            // Les contrôles ACL et Authenticode sont des doubles ; les paquets sont des fixtures texte.
            using var store = new UpdateStore(dir, orderKey, packageKey, true, checkDirectory, checkFile, new string('c', 64), (_, _, _) => { });
            using var journal = new UpdateMachineJournal(dir, orderKey, true, checkDirectory, checkFile);
            var delivery = new MachineUpdateDelivery(store, journal, _ => new FixtureSigner(orderKey));
            UpdatePackage Package(string version, long sequence, byte[] bytes)
            {
                var digest = SHA256.HashData(bytes);
                return new UpdatePackage(version, sequence, Convert.ToHexStringLower(digest), bytes.Length,
                    Convert.ToBase64String(packageKey.SignHash(digest, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)), false);
            }
            var bytes1 = Encoding.UTF8.GetBytes("fixture version 1 - pas un MSI");
            var bytes2 = Encoding.UTF8.GetBytes("fixture version 2 - pas un MSI");
            var package1 = Package("0.1.2", 2, bytes1);
            var package2 = Package("0.1.3", 3, bytes2);
            var catalog1 = new UpdateCatalog(actor.Organization, 1, now.AddHours(2), [package1]);
            var plan1 = new UpdateRollout(actor.Organization, package1.Version, [client], now.AddMinutes(-1), 1, 1);
            var policy = new UpdateMachinePolicy("kermaria-update-machine-policy-v1", actor.Organization, 1, now.AddMinutes(15), [new(client, thumb)]);
            var policyBytes = JsonSerializer.SerializeToUtf8Bytes(policy, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            var signedPolicy = new SignedUpdateCatalog(Convert.ToBase64String(policyBytes), Convert.ToBase64String(orderKey.SignData(policyBytes,
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
            store.StoreCatalog(actor, Guid.NewGuid(), UpdateAuthority.Sign(catalog1, orderKey, now), now);
            store.StoreMachinePolicy(actor, Guid.NewGuid(), signedPolicy, now);
            using (var input = new MemoryStream(bytes1)) store.StorePackage(actor, Guid.NewGuid(), package1.Version, input, now);
            store.ApprovePackage(actor, Guid.NewGuid(), package1.Version, 1, now);
            store.StoreAuthorizedRollout(actor, Guid.NewGuid(), plan1, state, clock, 1, null, journal);
            store.PublishPackage(actor, Guid.NewGuid(), package1.Version, 1, clock);
            var first = delivery.Poll(state, actor.Organization, client, thumb, origin, now);
            Check(first is not null, "Ordre initial absent.");
            var issued1 = journal.Read(actor.Organization).Single(e => e.Kind == "issued").Binding;
            using (var file = delivery.OpenPackage(state, actor.Organization, client, thumb, origin, 1, package1.Version, package1.Sha256, now))
            { using var output = new MemoryStream(); file.CopyTo(output); Check(output.ToArray().SequenceEqual(bytes1), "Paquet initial incorrect."); }

            clock.Now = now.AddMinutes(11);
            Check(store.CloseOrder(journal, actor, Guid.NewGuid(), Guid.Parse(issued1.DeploymentId), client,
                new string('A', 64), new string('B', 64), clock.Now), "Clôture de l'ordre expiré refusée.");
            Check(delivery.Poll(state, actor.Organization, client, thumb, origin, clock.Now) is null, "Même version réémise après clôture.");
            Check(journal.Read(actor.Organization).Count(e => e.Kind == "issued") == 1, "Nouvel ordre émis pour la même version.");
            var refused = false;
            try { using var unexpected = delivery.OpenPackage(state, actor.Organization, client, thumb, origin, 1, package1.Version, package1.Sha256, clock.Now); }
            catch (InvalidDataException) { refused = true; }
            Check(refused, "Téléchargement de la version clôturée accepté.");

            var catalog2 = new UpdateCatalog(actor.Organization, 2, now.AddHours(2), [package1, package2]);
            store.StoreCatalog(actor, Guid.NewGuid(), UpdateAuthority.Sign(catalog2, orderKey, clock.Now), clock.Now);
            using (var input = new MemoryStream(bytes2)) store.StorePackage(actor, Guid.NewGuid(), package2.Version, input, clock.Now);
            store.ApprovePackage(actor, Guid.NewGuid(), package2.Version, 2, clock.Now);
            var plan2 = new UpdateRollout(actor.Organization, package2.Version, [client], clock.Now.AddSeconds(-1), 1, 1);
            store.StoreAuthorizedRollout(actor, Guid.NewGuid(), plan2, state, clock, 2, null, journal);
            store.PublishPackage(actor, Guid.NewGuid(), package2.Version, 2, clock);
            var next = delivery.Poll(state, actor.Organization, client, thumb, origin, clock.Now);
            Check(next is not null && next != first, "Ordre de version supérieure absent.");
            var issued = journal.Read(actor.Organization).Where(e => e.Kind == "issued").OrderBy(e => e.Binding.Sequence).ToArray();
            Check(issued.Length == 2 && issued[1].Binding.Version == package2.Version && issued[1].Binding.Sequence > issued1.Sequence &&
                issued[1].Binding.DeploymentId != issued1.DeploymentId, "Nouvel ordre ou séquence incorrects.");
            using (var file = delivery.OpenPackage(state, actor.Organization, client, thumb, origin, 2, package2.Version, package2.Sha256, clock.Now))
            { using var output = new MemoryStream(); file.CopyTo(output); Check(output.ToArray().SequenceEqual(bytes2), "Paquet supérieur incorrect."); }
            Console.WriteLine("V213 distribution : clôture, refus de la même version et version supérieure vérifiés sur fixtures locales.");
        }
        finally { Directory.Delete(dir, true); }
    }
}
