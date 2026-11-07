using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

public static class UpdateMachineJournalTests
{
    public static void Run()
    {
        static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
        static void Reject(Action action, string message)
        {
            try { action(); } catch (Exception e) when (e is InvalidDataException or IOException or CryptographicException or JsonException or MachineResultConflictException) { return; }
            throw new Exception(message);
        }
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow; var id = Guid.NewGuid(); var eventId = Guid.NewGuid();
        var binding = new MachineOrderBinding("org-lab", "client-a", new string('a', 64), id.ToString("D"), 7, "0.1.0-rc.2");
        var package = new UpdatePackage(binding.Version, 2, new string('a', 64), 12, Convert.ToBase64String(new byte[64]), false);
        var catalog = new UpdateCatalog(binding.Organization, 1, now.AddHours(1), [package]);
        var plan = new UpdateRollout(binding.Organization, binding.Version, [binding.ClientId], now.AddMinutes(-1), 1, 1);
        SignedUpdateCatalog Sign(MachineOrderBinding b, ECDsa signer) => UpdateAuthority.CreateDeployment(catalog,
            plan with { Clients = [b.ClientId] }, b.ClientId, 0, b.Sequence, Guid.Parse(b.DeploymentId),
            new Uri("https://updates.example/package.msi"), now, now.AddMinutes(30), signer);
        var envelope = Sign(binding, key);
        byte[] Result(string state, Guid eventKey) => JsonSerializer.SerializeToUtf8Bytes(new {
            deploymentId = binding.DeploymentId, sequence = binding.Sequence, eventId = eventKey.ToString("D"), state, version = binding.Version });
        var failed = Result("failed", eventId);
        var dir = Path.Combine(Path.GetTempPath(), "kvp-orders-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            // The positive ACL checks are doubles; no Windows service or mTLS is exercised.
            Action<string> checkDir = p => { if (!Directory.Exists(p)) throw new InvalidDataException(); };
            Action<string> checkFile = p => { if (!File.Exists(p)) throw new InvalidDataException(); };
            Reject(() => { using var missing = new UpdateMachineJournal(dir, key, false, checkDir, checkFile); }, "Initialisation implicite");
            using (var journal = new UpdateMachineJournal(dir, key, true, checkDir, checkFile))
            {
                try { journal.RecordResult(binding.Organization, binding.ClientId, binding.CertificateSha256, failed, eventId.ToString("D"), now); throw new Exception("Résultat sans ordre accepté"); }
                catch (MachineResultConflictException) { }
                Reject(() => journal.RecordIssued(binding, Sign(binding, wrongKey), now), "Mauvais signataire");
                Check(journal.RecordIssued(binding, envelope, now), "Ordre non enregistré");
                Check(!journal.RecordIssued(binding, envelope, now.AddDays(1)), "Rejeu historique non reconnu");
                Reject(() => journal.RecordIssued(binding with { CertificateSha256 = new string('b', 64) }, envelope, now), "Collision identité");
                Reject(() => journal.RecordResult(binding.Organization, "client-b", binding.CertificateSha256, failed, eventId.ToString("D"), now), "Client différent");
                Reject(() => journal.RecordResult(binding.Organization, binding.ClientId, new string('b', 64), failed, eventId.ToString("D"), now), "Certificat différent");
                Reject(() => journal.RecordResult("org-other", binding.ClientId, binding.CertificateSha256, failed, eventId.ToString("D"), now), "Organisation différente");
                var wrongSequence = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(failed).Replace("\"sequence\":7", "\"sequence\":8"));
                Reject(() => journal.RecordResult(binding.Organization, binding.ClientId, binding.CertificateSha256, wrongSequence, eventId.ToString("D"), now), "Séquence différente");
                var wrongVersion = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(failed).Replace("0.1.0-rc.2", "0.1.0"));
                Reject(() => journal.RecordResult(binding.Organization, binding.ClientId, binding.CertificateSha256, wrongVersion, eventId.ToString("D"), now), "Version différente");
                Check(journal.RecordResult(binding.Organization, binding.ClientId, binding.CertificateSha256, failed, eventId.ToString("D"), now), "Résultat non enregistré");
                Check(!journal.RecordResult(binding.Organization, binding.ClientId, binding.CertificateSha256, failed, eventId.ToString("D"), now), "Rejeu résultat");
                Reject(() => journal.RecordResult(binding.Organization, binding.ClientId, binding.CertificateSha256, Result("installed", eventId), eventId.ToString("D"), now), "Collision résultat");
                Reject(() => journal.RecordResult(binding.Organization, binding.ClientId, binding.CertificateSha256, Result("installed", Guid.NewGuid()), Guid.NewGuid().ToString("D"), now), "Clé différente");
                var rollback = Guid.NewGuid();
                Check(journal.RecordResult(binding.Organization, binding.ClientId, binding.CertificateSha256, Result("rollback_succeeded", rollback), rollback.ToString("D"), now), "Rollback non enregistré");
                var extra = Guid.NewGuid();
                Reject(() => journal.RecordResult(binding.Organization, binding.ClientId, binding.CertificateSha256, Result("rollback_failed", extra), extra.ToString("D"), now), "Deux rollbacks acceptés");
                var sameSequence = binding with { DeploymentId = Guid.NewGuid().ToString("D") };
                Reject(() => journal.RecordIssued(sameSequence, Sign(sameSequence, key), now), "Séquence identique acceptée");
                var otherClient = binding with { ClientId = "client-b", DeploymentId = Guid.NewGuid().ToString("D"), Sequence = 8 };
                Reject(() => journal.RecordIssued(otherClient, Sign(otherClient, key), now), "Certificat ambigu accepté");
                Check(journal.Read("org-lab").Length == 3 && journal.Read("org-other").Length == 0, "Audit incorrect");
            }
            using (var restored = new UpdateMachineJournal(dir, key, false, checkDir, checkFile))
            {
                Check(restored.Read("org-lab").Length == 3, "Journal perdu au redémarrage");
                Check(!restored.RecordResult(binding.Organization, binding.ClientId, binding.CertificateSha256, failed, eventId.ToString("D"), now), "Rejeu après redémarrage");
            }
            Reject(() => { using var bad = new UpdateMachineJournal(dir, wrongKey, false, checkDir, checkFile); }, "Mauvaise clé après redémarrage");
            var failureDir = Path.Combine(dir, "failure"); Directory.CreateDirectory(failureDir);
            bool failCommit = true;
            Action<string> fault = p => { checkFile(p); if (failCommit && Path.GetFileName(p).StartsWith(".machine-journal-", StringComparison.Ordinal)) { failCommit = false; throw new IOException("Écriture simulée"); } };
            using (var failedJournal = new UpdateMachineJournal(failureDir, key, true, checkDir, fault))
            {
                Reject(() => failedJournal.RecordIssued(binding, envelope, now), "Échec d'audit accepté");
                Reject(() => failedJournal.Read("org-lab"), "Journal non fermé après échec");
            }
            using (var recovered = new UpdateMachineJournal(failureDir, key, false, checkDir, checkFile))
                Check(recovered.Read("org-lab").Length == 0, "Ordre partiel après échec");
            File.WriteAllText(Path.Combine(dir, "machine-orders.v1.json"), "{");
            Reject(() => { using var broken = new UpdateMachineJournal(dir, key, false, checkDir, checkFile); }, "Journal tronqué accepté");
        }
        finally { Directory.Delete(dir, true); }
        Console.WriteLine("UpdateMachineJournal : ordre, résultat, collisions et reprise vérifiés localement.");
    }
}
