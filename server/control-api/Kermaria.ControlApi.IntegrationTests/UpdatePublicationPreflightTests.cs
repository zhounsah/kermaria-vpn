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
        using var clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow;
        var request = new CertificateRequest("CN=Update Fixture", clientKey, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder(); san.AddUri(new Uri("urn:kermaria:update:LAB_ONLY:org-lab:client-a"));
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
        var csr = request.CreateSigningRequest();
        using var clientCert = request.CreateSelfSigned(now.AddMinutes(-1), now.AddHours(1));
        var thumb = Convert.ToHexStringLower(SHA256.HashData(clientCert.RawData));
        var plan = new UpdateRollout("org-lab", "0.1.2", ["client-a"], now, 1, 1);
        var policy = new UpdateMachinePolicy("kermaria-update-machine-policy-v1", "org-lab", 1, now.AddMinutes(5), [new("client-a", thumb)]);
        SignedUpdateCatalog Sign(UpdateMachinePolicy input, ECDsa signer)
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(input, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            return new(Convert.ToBase64String(bytes), Convert.ToBase64String(signer.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
        }
        try
        {
            using var state = new LabState(Path.Combine(directory, "audit.jsonl"), validateUpdateClientCertificate: _ => true);
            var actor = new Principal("admin", "admin", "org-lab");
            var signed = Sign(policy, key);
            Reject(() => UpdatePublicationPreflight.Check(state, plan, signed, key, now), "Client absent accepté");
            var requestId = Guid.NewGuid();
            state.UpdateEnrollments.Request(actor, Guid.NewGuid(), "reason", "client-a", requestId, csr, now);
            Reject(() => UpdatePublicationPreflight.Check(state, plan, signed, key, now), "Demande non approuvée acceptée");
            state.UpdateEnrollments.Approve(actor, Guid.NewGuid(), "reason", requestId, clientCert.RawData, now);
            UpdatePublicationPreflight.Check(state, plan, signed, key, now);
            Reject(() => UpdatePublicationPreflight.Check(state, plan, signed, wrongKey, now), "Mauvaise clé de politique");
            Reject(() => UpdatePublicationPreflight.Check(state, plan, signed, key, now.AddMinutes(6)), "Politique expirée acceptée");
            Reject(() => UpdatePublicationPreflight.Check(state, plan with { Organization = "org-other" }, signed, key, now), "Organisation différente acceptée");
            Reject(() => UpdatePublicationPreflight.Check(state, plan, Sign(policy with { Clients = [] }, key), key, now), "Politique sans autorisation acceptée");
            Reject(() => UpdatePublicationPreflight.Check(state, plan, Sign(policy with { Clients = [new("client-a", new string('b', 64))] }, key), key, now), "Certificat différent accepté");
            Reject(() => UpdatePublicationPreflight.Check(state, plan with { Clients = ["client-a", "client-a"] }, signed, key, now), "Cible dupliquée acceptée");
            state.UpdateEnrollments.Revoke(actor, Guid.NewGuid(), "reason", requestId, now);
            Reject(() => UpdatePublicationPreflight.Check(state, plan, signed, key, now), "Révocation ignorée");
            using var replacementKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var replacementRequest = new CertificateRequest("CN=Replacement", replacementKey, HashAlgorithmName.SHA256);
            replacementRequest.CertificateExtensions.Add(san.Build());
            replacementRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
            using var replacement = replacementRequest.CreateSelfSigned(now.AddMinutes(-1), now.AddHours(1));
            var replacementId = Guid.NewGuid();
            state.UpdateEnrollments.Request(actor, Guid.NewGuid(), "reason", "client-a", replacementId, replacementRequest.CreateSigningRequest(), now);
            state.UpdateEnrollments.Approve(actor, Guid.NewGuid(), "reason", replacementId, replacement.RawData, now);
            var replacementHash = Convert.ToHexStringLower(SHA256.HashData(replacement.RawData));
            UpdatePublicationPreflight.Check(state, plan, Sign(policy with { Clients = [new("client-a", replacementHash)] }, key), key, now);
            Reject(() => UpdatePublicationPreflight.Check(state, plan, signed, key, now), "Ancien certificat autorisé après rotation");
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
            using var raceState = new LabState(Path.Combine(raceDirectory, "audit.jsonl"), validateUpdateClientCertificate: _ => true);
            var raceId = Guid.NewGuid();
            raceState.UpdateEnrollments.Request(actor, Guid.NewGuid(), "reason", "client-a", raceId, csr, now);
            raceState.UpdateEnrollments.Approve(actor, Guid.NewGuid(), "reason", raceId, clientCert.RawData, now);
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
        Console.WriteLine("Prévol publication : enrôlement updater et politique vérifiés localement.");
    }

    private sealed class ExpiringClock(DateTimeOffset now) : TimeProvider
    {
        private int calls;
        public override DateTimeOffset GetUtcNow() => ++calls < 3 ? now : now.AddMinutes(6);
    }
}
