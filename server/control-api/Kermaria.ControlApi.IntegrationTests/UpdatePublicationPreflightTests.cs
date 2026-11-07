using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

public static class UpdatePublicationPreflightTests
{
    public static void Run()
    {
        static void Reject(Action action, string message)
        {
            try { action(); } catch (Exception e) when (e is InvalidDataException or CryptographicException or PlatformNotSupportedException) { return; }
            throw new Exception(message);
        }
        var directory = Path.Combine(Path.GetTempPath(), "kvp-publication-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow; var thumb = new string('a', 64);
        var plan = new UpdateRollout("org-lab", "0.1.2", ["client-a"], now, 1, 1);
        var policy = new UpdateMachinePolicy("kermaria-update-machine-policy-v1", "org-lab", 1, now.AddMinutes(5), [new("client-a", thumb)]);
        SignedUpdateCatalog Sign(UpdateMachinePolicy input, ECDsa signer)
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(input, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            return new(Convert.ToBase64String(bytes), Convert.ToBase64String(signer.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
        }
        try
        {
            using var state = new LabState(Path.Combine(directory, "audit.jsonl"));
            var actor = new Principal("admin", "admin", "org-lab"); var request = Guid.NewGuid();
            var signed = Sign(policy, key);
            Reject(() => UpdatePublicationPreflight.Check(state, plan, signed, key, now), "Client absent accepté");
            if (state.BeginEnrollment(actor, request, "fingerprint", "client-a", "correlation", "hub-a", 1, thumb) != 200)
                throw new Exception("Enrôlement fixture impossible");
            Reject(() => UpdatePublicationPreflight.Check(state, plan, signed, key, now), "Enrôlement non appliqué accepté");
            if (!state.ObserveEnrollment(actor, request, new EnrollmentResult("LAB_ONLY", "org-lab", "client-a", "applied", 1), "correlation"))
                throw new Exception("Enrôlement fixture non appliqué");
            UpdatePublicationPreflight.Check(state, plan, signed, key, now);
            Reject(() => UpdatePublicationPreflight.Check(state, plan, signed, wrongKey, now), "Mauvaise clé de politique");
            Reject(() => UpdatePublicationPreflight.Check(state, plan, signed, key, now.AddMinutes(6)), "Politique expirée acceptée");
            Reject(() => UpdatePublicationPreflight.Check(state, plan with { Organization = "org-other" }, signed, key, now), "Organisation différente acceptée");
            Reject(() => UpdatePublicationPreflight.Check(state, plan, Sign(policy with { Clients = [] }, key), key, now), "Révocation ignorée");
            Reject(() => UpdatePublicationPreflight.Check(state, plan, Sign(policy with { Clients = [new("client-a", new string('b', 64))] }, key), key, now), "Certificat différent accepté");
            Reject(() => UpdatePublicationPreflight.Check(state, plan with { Clients = ["client-a", "client-a"] }, signed, key, now), "Cible dupliquée acceptée");
            var duplicate = Guid.NewGuid();
            if (state.BeginEnrollment(actor, duplicate, "other", "client-a", "correlation", "hub-b", 2, thumb) != 200)
                throw new Exception("Doublon fixture absent");
            Reject(() => UpdatePublicationPreflight.Check(state, plan, signed, key, now), "Enrôlement ambigu accepté");

            Reject(() => { using var unused = UpdateOrderSigner.Open("invalid", key, now); }, "Pin mal formé accepté");
            UpdateOrderSigner.CheckPublicKey(key, key);
            Reject(() => UpdateOrderSigner.CheckPublicKey(key, wrongKey), "Clé publique différente acceptée");
            if (OperatingSystem.IsWindows())
            {
                var requestCert = new CertificateRequest("CN=Kermaria-Order-Test", key, HashAlgorithmName.SHA256);
                using var ephemeral = requestCert.CreateSelfSigned(now.AddMinutes(-1), now.AddHours(1));
                Reject(() => { using var unused = UpdateOrderSigner.Validate(ephemeral, key, now); }, "Clé utilisateur ou exportable acceptée");
            }
            var raceDirectory = Path.Combine(directory, "race"); Directory.CreateDirectory(raceDirectory);
            using var packageKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var raceState = new LabState(Path.Combine(raceDirectory, "audit.jsonl"));
            var raceId = Guid.NewGuid();
            if (raceState.BeginEnrollment(actor, raceId, "fixture", "client-a", "fixture", "hub-a", 1, thumb) != 200 ||
                !raceState.ObserveEnrollment(actor, raceId, new EnrollmentResult("LAB_ONLY", "org-lab", "client-a", "applied", 1), "fixture"))
                throw new Exception("Enrôlement de course impossible");
            var bytes = new byte[] { 1, 2, 3 }; var hash = SHA256.HashData(bytes);
            var package = new UpdatePackage("0.1.2", 1, Convert.ToHexStringLower(hash), bytes.Length,
                Convert.ToBase64String(packageKey.SignHash(hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)), false);
            using (var store = new UpdateStore(raceDirectory, key, packageKey, true))
            {
                store.StoreCatalog(actor, Guid.NewGuid(), UpdateAuthority.Sign(new("org-lab", 1, now.AddMinutes(10), [package]), key, now), now);
                store.StoreMachinePolicy(actor, Guid.NewGuid(), signed, now);
                store.StorePackage(actor, Guid.NewGuid(), package.Version, new MemoryStream(bytes), now);
                try
                {
                    store.StoreAuthorizedRollout(actor, Guid.NewGuid(), plan, raceState, new ExpiringClock(now), 1, null);
                    throw new Exception("Politique expirée pendant l'écriture acceptée");
                }
                catch (PublicationPolicyUnavailableException) { }
                Reject(() => store.Audit("org-lab"), "Stockage non fermé après échec de commit");
            }
            using (var recovered = new UpdateStore(raceDirectory, key, packageKey))
                if (recovered.Audit("org-lab").Any(e => e.Operation == "rollout")) throw new Exception("Plan partiel après expiration");
        }
        finally { Directory.Delete(directory, true); }
        Console.WriteLine("Prévol publication : politique, cibles et refus de clé non machine vérifiés localement.");
    }

    private sealed class ExpiringClock(DateTimeOffset now) : TimeProvider
    {
        private int calls;
        public override DateTimeOffset GetUtcNow() => ++calls < 3 ? now : now.AddMinutes(6);
    }
}
