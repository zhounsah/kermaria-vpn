using System.Security.Cryptography;
using System.Text;

public static class UpdateStoreTests
{
    public static void Run()
    {
        static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
        static void Reject(Action action, string message)
        {
            try { action(); } catch (InvalidDataException) { return; }
            throw new Exception(message);
        }
        using var catalogKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var packageKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow;
        var content = Encoding.UTF8.GetBytes("fixture locale - pas un MSI");
        var hash = SHA256.HashData(content);
        var package = new UpdatePackage("0.1.2", 2, Convert.ToHexStringLower(hash), content.Length,
            Convert.ToBase64String(packageKey.SignHash(hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)), false);
        var catalog = new UpdateCatalog("org-lab", 1, now.AddHours(2), [package]);
        var envelope = UpdateAuthority.Sign(catalog, catalogKey, now);
        var actor = new Principal("admin", "admin", "org-lab");
        var plan = new UpdateRollout("org-lab", package.Version, ["client-a", "client-b"], now.AddMinutes(5), 1, 30);
        var catalogId = Guid.NewGuid(); var packageId = Guid.NewGuid(); var planId = Guid.NewGuid();
        var dir = Path.Combine(Path.GetTempPath(), "kvp-update-store-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var gateDirectory = Path.Combine(dir, "release-gate"); Directory.CreateDirectory(gateDirectory);
            using (var gate = new UpdateStore(gateDirectory, catalogKey, packageKey, true))
            {
                var forbidden = package with { Version = "0.1.8" };
                Reject(() => gate.StoreCatalog(actor, Guid.NewGuid(),
                    UpdateAuthority.Sign(new("org-lab", 1, now.AddHours(1), [forbidden]), catalogKey, now), now),
                    "Artefact 0.1.8 étranger accepté");
            }
            var candidatePath = Environment.GetEnvironmentVariable("KVP_TEST_MSI_PATH");
            var expectedCandidateHash = Environment.GetEnvironmentVariable("KVP_TEST_MSI_SHA256");
            if (!string.IsNullOrEmpty(candidatePath) && !string.IsNullOrEmpty(expectedCandidateHash)) {
                var candidateDir = Path.Combine(dir, "candidate"); Directory.CreateDirectory(candidateDir);
                using var candidateFile = File.OpenRead(candidatePath);
                var candidateDigest = SHA256.HashData(candidateFile);
                Check(Convert.ToHexStringLower(candidateDigest) == expectedCandidateHash, "Empreinte MSI différente");
                var candidatePackage = new UpdatePackage("0.1.2", 1, expectedCandidateHash, candidateFile.Length,
                    Convert.ToBase64String(packageKey.SignHash(candidateDigest, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)), false);
                var candidateCatalog = UpdateAuthority.Sign(new UpdateCatalog("org-lab", 1, now.AddHours(1), [candidatePackage]), catalogKey, now);
                using (var candidateStore = new UpdateStore(candidateDir, catalogKey, packageKey, true)) {
                    Check(candidateStore.StoreCatalog(actor, Guid.NewGuid(), candidateCatalog, now), "Catalogue du MSI non stocké");
                    candidateFile.Position = 0;
                    Check(candidateStore.StorePackage(actor, Guid.NewGuid(), "0.1.2", candidateFile, now), "MSI non stocké");
                    var statusJson = System.Text.Json.JsonSerializer.Serialize(candidateStore.Status("org-lab", now));
                    Check(statusJson.Contains("quarantined"), "MSI non quarantainé");
                }
                using (var candidateReopened = new UpdateStore(candidateDir, catalogKey, packageKey))
                    Check(candidateReopened.Audit("org-lab").Length == 2, "MSI non relu après redémarrage");
                Console.WriteLine("MSI fourni : catalogue ECDSA de test stocké, paquet en quarantaine et reprise locale vérifiés.");
            }
            try { using var missing = new UpdateStore(dir, catalogKey, packageKey); throw new Exception("Initialisation implicite acceptée"); }
            catch (FileNotFoundException) { }
            using (var store = new UpdateStore(dir, catalogKey, packageKey, initialize: true))
            {
                try { using var concurrent = new UpdateStore(dir, catalogKey, packageKey); throw new Exception("Verrou concurrent accepté"); }
                catch (IOException) { }
                Reject(() => store.StoreCatalog(actor with { Role = "auditor" }, Guid.NewGuid(), envelope, now), "Auditeur admis");
                Reject(() => store.StoreCatalog(actor with { Organization = "org-other" }, Guid.NewGuid(), envelope, now), "Catalogue inter-organisation accepté");
                Reject(() => store.StoreCatalog(actor, Guid.NewGuid(), envelope with { Payload = Convert.ToBase64String("{}"u8) }, now), "Catalogue altéré accepté");
                Check(store.StoreCatalog(actor, catalogId, envelope, now), "Catalogue non stocké");
                Check(store.ReadCurrentCatalog("org-lab", now) == envelope, "Enveloppe signée perdue");
                Reject(() => store.ReadCurrentCatalog("org-other", now), "Catalogue inter-organisation accessible");
                Reject(() => store.ReadCurrentCatalog("org-lab", now.AddHours(3)), "Catalogue expiré accessible");
                Check(!store.StoreCatalog(actor, catalogId, envelope, now), "Rejeu catalogue non reconnu");
                Reject(() => store.StoreCatalog(actor, catalogId, envelope with { Signature = "AA==" }, now), "Clé réutilisée avec contenu distinct");
                Reject(() => store.StoreCatalog(actor, Guid.NewGuid(), envelope, now), "Révision répétée acceptée");
                Reject(() => store.StoreRollout(actor, planId, plan, now), "Plan sans paquet accepté");
                Reject(() => store.StorePackage(actor, packageId, package.Version, new MemoryStream(content[..^1]), now), "Paquet tronqué accepté");
                Check(store.Audit("org-lab").Length == 1, "Audit après échec incohérent");
                Check(store.StorePackage(actor, packageId, package.Version, new MemoryStream(content), now), "Paquet non stocké");
                Reject(() => store.StorePackage(actor, packageId, package.Version, new MemoryStream(new byte[content.Length]), now), "Rejeu de paquet différent accepté");
                Check(!store.StorePackage(actor, packageId, package.Version, new MemoryStream(content), now), "Rejeu paquet non reconnu");
                Check(store.StoreRollout(actor, planId, plan, now), "Plan non stocké");
                Reject(() => store.StoreRollout(actor, planId, plan with { BatchSize = 2 }, now), "Conflit de plan accepté");
                var exposed = store.Audit("org-lab");
                Check(exposed.Length == 3 && exposed[0].Catalog == envelope && exposed[1].CatalogRevision == 1 && exposed[2].Rollout!.Clients[0] == "client-a", "Association ou audit incorrect");
                exposed[2].Rollout!.Clients[0] = "modified";
                plan.Clients[0] = "modified";
                Check(store.Audit("org-lab")[2].Rollout!.Clients[0] == "client-a", "Mutation externe du plan");
                Check(store.Audit("org-other").Length == 0, "Audit inter-organisation");
                var changed = UpdateAuthority.Sign(catalog with { Revision = 2, Packages = [package with { Sha256 = new string('b', 64) }] }, catalogKey, now);
                Reject(() => store.StoreCatalog(actor, Guid.NewGuid(), changed, now), "Réécriture d'une version acceptée");
                var lower = UpdateAuthority.Sign(catalog with { Revision = 2, Packages = [package with { Version = "0.1.3", Sequence = 1 }] }, catalogKey, now);
                Reject(() => store.StoreCatalog(actor, Guid.NewGuid(), lower, now), "Séquence rétrograde acceptée");
                var revoked = UpdateAuthority.Sign(catalog with { Revision = 2, Packages = [package with { Revoked = true }] }, catalogKey, now);
                Check(store.StoreCatalog(actor, Guid.NewGuid(), revoked, now), "Catalogue de révocation non stocké");
                Reject(() => store.StorePackage(actor, Guid.NewGuid(), package.Version, new MemoryStream(content), now), "Paquet révoqué accepté");
                var unrevoked = UpdateAuthority.Sign(catalog with { Revision = 3 }, catalogKey, now);
                Reject(() => store.StoreCatalog(actor, Guid.NewGuid(), unrevoked, now), "Réactivation d'une version révoquée acceptée");
                Reject(() => store.StoreRollout(actor, Guid.NewGuid(), plan, now), "Plan pour paquet révoqué accepté");
            }
            plan.Clients[0] = "client-a";
            using (var reopened = new UpdateStore(dir, catalogKey, packageKey))
            {
                Check(reopened.Audit("org-lab").Length == 4, "État perdu au redémarrage");
                Reject(() => reopened.StoreCatalog(actor, Guid.NewGuid(), UpdateAuthority.Sign(catalog with { Revision = 3 }, catalogKey, now), now), "Révocation perdue après redémarrage");
                Check(!reopened.StoreRollout(actor, planId, plan, now.AddDays(1)), "Plan non idempotent après redémarrage");
                Check(!reopened.StorePackage(actor, packageId, package.Version, new MemoryStream(content), now.AddDays(1)), "Paquet non idempotent après redémarrage");
            }
            Reject(() => { using var wrong = new UpdateStore(dir, wrongKey, packageKey); }, "Mauvaise clé catalogue acceptée");
            var packagePath = Path.Combine(dir, "package-" + package.Sha256 + ".bin");
            File.WriteAllBytes(packagePath, new byte[content.Length]);
            Reject(() => { using var corrupt = new UpdateStore(dir, catalogKey, packageKey); }, "Paquet corrompu accepté au redémarrage");
            File.WriteAllBytes(packagePath, content);
            File.WriteAllText(Path.Combine(dir, "update-store.v1.json"), "{");
            try { using var corrupt = new UpdateStore(dir, catalogKey, packageKey); throw new Exception("État tronqué accepté"); }
            catch (System.Text.Json.JsonException) { }
        }
        finally { Directory.Delete(dir, true); }
        Console.WriteLine("UpdateStore : journal, signatures, idempotence et refus locaux vérifiés.");
    }
}
