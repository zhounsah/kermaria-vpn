using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

public static class UpdateMachinePolicyTests
{
    public static void Run()
    {
        static void Check(bool value, string message) { if (!value) throw new Exception(message); }
        static void Reject(Action action, string message) { try { action(); } catch (InvalidDataException) { return; } throw new Exception(message); }
        using var catalogKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var packageKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        SignedUpdateCatalog Sign(UpdateMachinePolicy value, ECDsa key) {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(value, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            return new(Convert.ToBase64String(bytes), Convert.ToBase64String(key.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
        }
        var now = DateTimeOffset.UtcNow; var hash = new string('a',64); var actor = new Principal("admin", "admin", "org-lab");
        var policy = new UpdateMachinePolicy("kermaria-update-machine-policy-v1", "org-lab", 1, now.AddMinutes(10), [new("client-a", hash)]);
        var envelope = Sign(policy, catalogKey); var id = Guid.NewGuid();
        var dir = Path.Combine(Path.GetTempPath(), "kvp-update-policy-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(dir);
        try {
            using (var store = new UpdateStore(dir, catalogKey, packageKey, true)) {
                Reject(() => store.MachineAuthorized("org-lab", "client-a", hash, now), "Politique absente acceptée");
                Reject(() => store.StoreMachinePolicy(actor with { Role = "auditor" }, Guid.NewGuid(), envelope, now), "Auditeur admis");
                Reject(() => store.StoreMachinePolicy(actor, Guid.NewGuid(), Sign(policy, wrongKey), now), "Signataire étranger admis");
                Reject(() => store.StoreMachinePolicy(actor, Guid.NewGuid(), Sign(policy with { Organization = "org-other" }, catalogKey), now), "Organisation différente admise");
                Reject(() => store.StoreMachinePolicy(actor, Guid.NewGuid(), Sign(policy with { ExpiresAt = now.AddMinutes(16) }, catalogKey), now), "Durée trop longue admise");
                Reject(() => store.StoreMachinePolicy(actor, Guid.NewGuid(), Sign(policy with { Clients = [new("client-a", hash), new("client-b", hash)] }, catalogKey), now), "Certificat ambigu admis");
                Check(store.StoreMachinePolicy(actor, id, envelope, now), "Politique non enregistrée");
                Check(!store.StoreMachinePolicy(actor, id, envelope, now), "Rejeu non reconnu");
                Check(store.MachineAuthorized("org-lab", "client-a", hash, now), "Cible autorisée refusée");
                var fixture = Encoding.UTF8.GetBytes("paquet de test"); var digest = SHA256.HashData(fixture);
                var package = new UpdatePackage("0.1.2", 1, Convert.ToHexStringLower(digest), fixture.Length,
                    Convert.ToBase64String(packageKey.SignHash(digest, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)), false);
                var catalog = new UpdateCatalog("org-lab", 1, now.AddMinutes(12), [package]);
                var signedCatalog = UpdateAuthority.Sign(catalog, catalogKey, now);
                store.StoreCatalog(actor, Guid.NewGuid(), signedCatalog, now);
                Check(store.ReadAuthorizedCatalog("org-lab", "client-a", hash, now) == signedCatalog, "Catalogue autorisé indisponible");
                try { store.ReadAuthorizedCatalog("org-lab", "client-b", hash, now); throw new Exception("Catalogue autorisé au mauvais poste"); }
                catch (MachineAuthorizationDeniedException) { }
                using var journal = new UpdateMachineJournal(dir, catalogKey, true, _ => { }, _ => { });
                var deployment = Guid.NewGuid(); var eventId = Guid.NewGuid();
                var rollout = new UpdateRollout("org-lab", package.Version, ["client-a"], now, 1, 1);
                var order = UpdateAuthority.CreateDeployment(catalog, rollout, "client-a", 0, 1, deployment, new Uri("https://updates.example/package.msi"), now, now.AddMinutes(10), catalogKey);
                var binding = new MachineOrderBinding("org-lab", "client-a", hash, deployment.ToString("D"), 1, package.Version);
                journal.RecordIssued(binding, order, now);
                var report = new UpdateMachineResult(binding.DeploymentId, 1, eventId.ToString("D"), "failed", package.Version);
                var bytes = JsonSerializer.SerializeToUtf8Bytes(report, new JsonSerializerOptions(JsonSerializerDefaults.Web));
                Check(store.RecordAuthorizedResult(journal, "org-lab", "client-a", hash, bytes, eventId.ToString("D"), now), "Résultat autorisé refusé");

                Check(!store.MachineAuthorized("org-lab", "client-b", hash, now), "Cible étrangère autorisée");
                Reject(() => store.MachineAuthorized("org-lab", "client-a", hash, now.AddMinutes(11)), "Politique expirée admise");
                Reject(() => store.StoreMachinePolicy(actor, Guid.NewGuid(), envelope, now), "Même révision admise");
                Check(store.StoreMachinePolicy(actor, Guid.NewGuid(), Sign(policy with { Revision = 2, Clients = [] }, catalogKey), now), "Révocation non enregistrée");
                Check(!store.MachineAuthorized("org-lab", "client-a", hash, now), "Révocation ignorée");
                try { store.RecordAuthorizedResult(journal, "org-lab", "client-a", hash, bytes, eventId.ToString("D"), now); throw new Exception("Résultat après révocation admis"); }
                catch (MachineAuthorizationDeniedException) { }
            }
            using var reopened = new UpdateStore(dir, catalogKey, packageKey);
            Check(!reopened.MachineAuthorized("org-lab", "client-a", hash, now), "Révocation perdue au redémarrage");
        } finally { Directory.Delete(dir, true); }
        Console.WriteLine("Politique machine : signatures, fraîcheur, révocation et reprise vérifiées localement.");
    }
}
