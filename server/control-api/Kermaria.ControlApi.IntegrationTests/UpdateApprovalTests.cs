using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

public static class UpdateApprovalTests
{
    public static void Run()
    {
        static void Check(bool ok, string why) { if (!ok) throw new Exception(why); }
        static void Reject(Action action, string why)
        {
            try { action(); } catch (Exception e) when (e is InvalidDataException or IOException or CryptographicException or PlatformNotSupportedException or PackagePublicationConflictException) { return; }
            throw new Exception(why);
        }
        static void Unavailable(Action action, string why)
        {
            try { action(); } catch (PackagePublicationUnavailableException) { return; }
            throw new Exception(why);
        }
        var directory = Path.Combine(Path.GetTempPath(), "kvp-authenticode-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        using var catalogKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var packageKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow; var content = Encoding.UTF8.GetBytes("fixture non signee, pas un MSI");
        var hash = SHA256.HashData(content);
        var package = new UpdatePackage("0.1.2", 2, Convert.ToHexStringLower(hash), content.Length,
            Convert.ToBase64String(packageKey.SignHash(hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)), false);
        var catalog = new UpdateCatalog("org-lab", 1, now.AddHours(1), [package]);
        var actor = new Principal("admin", "admin", "org-lab");
        string pin = new string('a', 64); Guid approvalId = Guid.NewGuid(); Guid publicationId = Guid.NewGuid();
        try
        {
            using (var store = new UpdateStore(directory, catalogKey, packageKey, true))
            {
                store.StoreCatalog(actor, Guid.NewGuid(), UpdateAuthority.Sign(catalog, catalogKey, now), now);
                store.StorePackage(actor, Guid.NewGuid(), package.Version, new MemoryStream(content), now);
                Reject(() => store.ApprovePackage(actor, approvalId, package.Version, 1, now), "Approbation sans pin acceptée");
                Unavailable(() => store.PublishPackage(actor, publicationId, package.Version, 1, new FixedClock(now)), "Publication sans pin acceptée");
                Check(store.Audit("org-lab").Length == 2, "Échec enregistré comme approbation");
            }
            // Reconstitue un état historique sans les nouveaux champs facultatifs.
            string statePath = Path.Combine(directory, "update-store.v1.json");
            var oldState = JsonNode.Parse(File.ReadAllText(statePath))!;
            foreach (var item in oldState["events"]!.AsArray()) { item!.AsObject().Remove("signerSha256"); item.AsObject().Remove("packageSha256"); }
            File.WriteAllText(statePath, oldState.ToJsonString());
            if (OperatingSystem.IsWindows())
            {
                using var native = new UpdateStore(directory, catalogKey, packageKey, false, pin);
                Reject(() => native.ApprovePackage(actor, Guid.NewGuid(), package.Version, 1, now), "Fichier non signé accepté par Windows");
                Check(native.Audit("org-lab").Length == 2, "Échec Windows écrit dans l'état");
            }
            using (var refused = new UpdateStore(directory, catalogKey, packageKey, false, null, null, pin,
                (_, _, _) => throw new InvalidDataException("Mauvais signataire simulé")))
            {
                Reject(() => refused.ApprovePackage(actor, Guid.NewGuid(), package.Version, 1, now), "Signature simulée incorrecte acceptée");
                Check(refused.Audit("org-lab").Length == 2, "Refus simulé écrit dans l'état");
            }
            int checks = 0; bool trust = true;
            Action<string, FileStream, string> fake = (_, _, configuredPin) => { Check(configuredPin == pin, "Pin différent"); checks++; if (!trust) throw new InvalidDataException("Chaîne indisponible simulée"); };
            using (var store = new UpdateStore(directory, catalogKey, packageKey, false, null, null, pin, fake))
            {
                Reject(() => store.ApprovePackage(actor with { Role = "auditor" }, Guid.NewGuid(), package.Version, 1, now), "Auditeur autorisé");
                Reject(() => store.ApprovePackage(actor with { Organization = "org-other" }, Guid.NewGuid(), package.Version, 1, now), "Autre organisation acceptée");
                Reject(() => store.ApprovePackage(actor, Guid.NewGuid(), package.Version, 2, now), "Révision différente acceptée");
                Unavailable(() => store.PublishPackage(actor, publicationId, package.Version, 1, new FixedClock(now)), "Publication sans approbation acceptée");
                string storedPath = Path.Combine(directory, "package-" + package.Sha256 + ".bin");
                File.WriteAllBytes(storedPath, new byte[content.Length]);
                Reject(() => store.ApprovePackage(actor, Guid.NewGuid(), package.Version, 1, now), "Paquet altéré accepté");
                Check(checks == 0, "Vérificateur appelé sur paquet altéré");
                File.WriteAllBytes(storedPath, content);
                Check(store.ApprovePackage(actor, approvalId, package.Version, 1, now), "Approbation fixture absente");
                Check(!store.ApprovePackage(actor, approvalId, package.Version, 1, now), "Rejeu fixture incorrect");
                Check(checks == 1 && store.Audit("org-lab").Last().SignerSha256 == pin, "Audit ou vérification incorrects");
                File.WriteAllBytes(storedPath, new byte[content.Length]);
                Unavailable(() => store.PublishPackage(actor, publicationId, package.Version, 1, new FixedClock(now)), "Paquet altéré publié");
                File.WriteAllBytes(storedPath, content);
                Reject(() => store.PublishPackage(actor with { Role = "auditor" }, Guid.NewGuid(), package.Version, 1, new FixedClock(now)), "Publication auditeur acceptée");
                Check(store.PublishPackage(actor, publicationId, package.Version, 1, new FixedClock(now)), "Publication fixture absente");
                Check(!store.PublishPackage(actor, publicationId, package.Version, 1, new FixedClock(now)), "Rejeu publication incorrect");
                Check(checks == 3, "Chaîne non revérifiée à chaque publication");
                trust = false;
                Unavailable(() => store.PublishPackage(actor, publicationId, package.Version, 1, new FixedClock(now)), "Rejeu accepté malgré chaîne invalide");
                trust = true;
                Unavailable(() => store.PublishPackage(actor, Guid.NewGuid(), package.Version, 1, new FixedClock(now.AddHours(2))), "Catalogue expiré accepté");
                Reject(() => store.PublishPackage(actor, publicationId, package.Version, 1, new FixedClock(now), new string('A', 64)), "Motif de publication modifié accepté");
                var status = JsonSerializer.Serialize(store.Status("org-lab", now));
                Check(status.Contains("publication_recorded") && status.Contains("recorded_historical"), "Publication ou historique incorrect");
            }
            using (var reopened = new UpdateStore(directory, catalogKey, packageKey, false, null, null, pin, fake))
            {
                Check(!reopened.ApprovePackage(actor, approvalId, package.Version, 1, now.AddDays(2)), "Rejeu durable perdu");
                Check(!reopened.PublishPackage(actor, publicationId, package.Version, 1, new FixedClock(now)), "Rejeu publication perdu au redémarrage");
                Reject(() => reopened.ApprovePackage(actor, approvalId, package.Version, 1, now, new string('A', 64)), "Changement de motif accepté");
            }
            using (var race = new UpdateStore(directory, catalogKey, packageKey, false, null, null, pin, fake))
            {
                Unavailable(() => race.PublishPackage(actor, Guid.NewGuid(), package.Version, 1, new ExpiringClock(now)), "Expiration pendant le commit acceptée");
                Reject(() => race.Audit("org-lab"), "Stockage non fermé après échec du commit");
            }
            using (var afterRace = new UpdateStore(directory, catalogKey, packageKey, false, null, null, pin, fake))
            {
                Check(afterRace.Audit("org-lab").Count(e => e.Operation == "publication") == 1, "Publication partielle conservée");
                afterRace.StoreCatalog(actor, Guid.NewGuid(), UpdateAuthority.Sign(catalog with { Revision = 2, Packages = [package with { Revoked = true }] }, catalogKey, now), now);
                Unavailable(() => afterRace.PublishPackage(actor, Guid.NewGuid(), package.Version, 2, new FixedClock(now)), "Paquet révoqué publié");
                Unavailable(() => afterRace.PublishPackage(actor, publicationId, package.Version, 1, new FixedClock(now)), "Rejeu publié après révocation");
            }
            using (var rotated = new UpdateStore(directory, catalogKey, packageKey, false, null, null, new string('b', 64), fake))
            {
                var status = JsonSerializer.Serialize(rotated.Status("org-lab", now));
                Check(!status.Contains("recorded_historical"), "Ancien pin conservé actif");
                Reject(() => rotated.ApprovePackage(actor, approvalId, package.Version, 1, now), "Rejeu avec nouveau pin accepté");
                Unavailable(() => rotated.PublishPackage(actor, Guid.NewGuid(), package.Version, 1, new FixedClock(now)), "Approbation d'un ancien pin acceptée");
            }
            File.WriteAllBytes(Path.Combine(directory, "package-" + package.Sha256 + ".bin"), new byte[content.Length]);
            Reject(() => { using var tampered = new UpdateStore(directory, catalogKey, packageKey, false, pin); }, "Paquet altéré accepté à la reprise");
        }
        finally { Directory.Delete(directory, true); }
        Console.WriteLine("UpdateApproval : refus natif fichier non signé, idempotence et audit sur doubles.");
    }

    private sealed class FixedClock(DateTimeOffset value) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => value;
    }
    private sealed class ExpiringClock(DateTimeOffset value) : TimeProvider
    {
        private int calls;
        public override DateTimeOffset GetUtcNow() => ++calls < 4 ? value : value.AddHours(2);
    }
}
