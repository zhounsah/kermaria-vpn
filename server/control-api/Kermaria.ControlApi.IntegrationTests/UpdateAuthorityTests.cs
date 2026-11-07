using System.Security.Cryptography;
using System.Text;

public static class UpdateAuthorityTests
{
    public static void Run() {
        static void Check(bool ok, string why) { if (!ok) throw new InvalidOperationException(why); }
        static void Reject(Action action, string why) { try { action(); } catch (InvalidDataException) { return; } throw new InvalidOperationException(why); }
        var candidatePath = Environment.GetEnvironmentVariable("KVP_TEST_MSI_PATH");
        var candidateHash = Environment.GetEnvironmentVariable("KVP_TEST_MSI_SHA256");
        if (!string.IsNullOrEmpty(candidatePath) && !string.IsNullOrEmpty(candidateHash)) {
            using var candidateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var file = File.OpenRead(candidatePath);
            var digest = SHA256.HashData(file);
            Check(Convert.ToHexStringLower(digest) == candidateHash, "empreinte MSI inattendue");
            var candidate = new UpdatePackage("0.1.2", 1, candidateHash, file.Length,
                Convert.ToBase64String(candidateKey.SignHash(digest, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)), false);
            file.Position = 0;
            UpdateAuthority.VerifyPackage(file, candidate, candidateKey);
            Console.WriteLine("MSI fourni : empreinte et signature ECDSA de test vérifiées ; Authenticode non qualifié.");
        }
        Check(UpdateAuthority.ValidProductVersion("0.1.2") && UpdateAuthority.ValidProductVersion("255.255.65535"), "Version MSI canonique refusée");
        foreach (var invalid in new[] { "0.1.0-rc.2", "0.1.2.0", "0.01.2", "256.1.2", "0.256.2", "0.1.65536", "-1.1.2" })
            Check(!UpdateAuthority.ValidProductVersion(invalid), "Version MSI non canonique acceptée");
        using var catalogKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var packageKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow; var bytes = Encoding.UTF8.GetBytes("fixture: ceci n'est pas un MSI");
        var hash = SHA256.HashData(bytes);
        var package = new UpdatePackage("0.1.2", 2, Convert.ToHexStringLower(hash), bytes.Length, Convert.ToBase64String(packageKey.SignHash(hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)), false);
        var catalog = new UpdateCatalog("org-lab", 5, now.AddHours(1), [package]);
        var signed = UpdateAuthority.Sign(catalog, catalogKey, now);
        var checkedCatalog = UpdateAuthority.Verify(signed, catalogKey, "org-lab", 5, now);
        UpdateAuthority.VerifyPackage(new MemoryStream(bytes), checkedCatalog.Packages[0], packageKey);
        Reject(() => UpdateAuthority.Verify(signed, wrongKey, "org-lab", 5, now), "mauvaise clé catalogue");
        Reject(() => UpdateAuthority.Verify(signed, catalogKey, "org-other", 5, now), "organisation");
        Reject(() => UpdateAuthority.Verify(signed, catalogKey, "org-lab", 6, now), "ancienne révision");
        Reject(() => UpdateAuthority.Verify(signed, catalogKey, "org-lab", 5, now.AddHours(2)), "expiration");
        Reject(() => UpdateAuthority.Verify(signed with { Payload = Convert.ToBase64String(Encoding.UTF8.GetBytes("{}")) }, catalogKey, "org-lab", 5, now), "modification");
        Reject(() => UpdateAuthority.VerifyPackage(new MemoryStream(bytes.Concat(new byte[]{0}).ToArray()), package, packageKey), "paquet modifié");
        Reject(() => UpdateAuthority.VerifyPackage(new MemoryStream(bytes[..^1]), package, packageKey), "paquet tronqué");
        Reject(() => UpdateAuthority.VerifyPackage(new MemoryStream(bytes), package, wrongKey), "mauvaise signature paquet");
        Reject(() => UpdateAuthority.VerifyPackage(new MemoryStream(bytes), package with { Revoked = true }, packageKey), "révocation");
        Reject(() => UpdateAuthority.Sign(catalog with { Packages = [package, package] }, catalogKey, now), "doublons");
        SignedUpdateCatalog SignedText(string text) {
            var raw = Encoding.UTF8.GetBytes(text);
            return new(Convert.ToBase64String(raw), Convert.ToBase64String(catalogKey.SignData(raw, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
        }
        Reject(() => UpdateAuthority.Verify(SignedText("{\"organization\":\"org-lab\",\"organization\":\"org-lab\"}"), catalogKey, "org-lab", 1, now), "JSON signé à propriété dupliquée");
        var incomplete = System.Text.Json.JsonSerializer.Serialize(new { organization = "org-lab", revision = 5, expiresAt = now.AddHours(1), packages = new[] { new { version = package.Version, sequence = 2, sha256 = package.Sha256, size = package.Size, signature = package.Signature } } });
        Reject(() => UpdateAuthority.Verify(SignedText(incomplete), catalogKey, "org-lab", 1, now), "révocation absente");

        var rollout = new UpdateRollout("org-lab", package.Version, ["a", "b", "c"], now.AddMinutes(10), 2, 30);
        Check(!UpdateAuthority.IsEligible(rollout, checkedCatalog, "a", 1, now), "calendrier");
        Check(UpdateAuthority.IsEligible(rollout, checkedCatalog, "b", 1, now.AddMinutes(10)), "premier lot");
        Check(!UpdateAuthority.IsEligible(rollout, checkedCatalog, "c", 1, now.AddMinutes(39)), "lot suivant différé");
        Check(UpdateAuthority.IsEligible(rollout, checkedCatalog, "c", 1, now.AddMinutes(40)), "lot suivant");
        Check(!UpdateAuthority.IsEligible(rollout, checkedCatalog, "a", 2, now.AddMinutes(11)), "anti rollback");
        Check(!UpdateAuthority.IsEligible(rollout, checkedCatalog, "other", 1, now.AddMinutes(11)), "cible étrangère");
        Check(!UpdateAuthority.IsEligible(rollout, checkedCatalog with { Packages = [package with { Revoked = true }] }, "a", 1, now.AddMinutes(11)), "version révoquée");
        // Deux bibliothèques distinctes échangent des octets signés, sans serveur ni MSI réel.
        var numericPackage = package with { Version = "0.1.2" };
        var numericCatalog = catalog with { Packages = [numericPackage] };
        var verified = UpdateAuthority.Verify(UpdateAuthority.Sign(numericCatalog, catalogKey, now), catalogKey, "org-lab", 5, now);
        var numericRollout = rollout with { Version = numericPackage.Version, NotBefore = now };
        var order = UpdateAuthority.CreateDeployment(verified, numericRollout, "a", 1, 7, Guid.NewGuid(), new Uri("https://updates.example/package.msi"), now, now.AddMinutes(20), catalogKey);
        var wire = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(order, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web));
        var clientOrder = Kermaria.Update.UpdateMetadata.Verify(wire, catalogKey, "a", 6, now, new Uri("https://updates.example/"));
        Kermaria.Update.PackageDigest.VerifyAsync(new MemoryStream(bytes), clientOrder.Package, packageKey, CancellationToken.None).GetAwaiter().GetResult();
        Reject(() => Kermaria.Update.UpdateMetadata.Verify(wire, catalogKey, "b", 6, now, new Uri("https://updates.example/")), "ordre destiné à un autre poste");
        Reject(() => UpdateAuthority.CreateDeployment(verified, numericRollout, "c", 1, 7, Guid.NewGuid(), new Uri("https://updates.example/package.msi"), now, now.AddMinutes(20), catalogKey), "lot pas encore ouvert");
        Console.WriteLine("UpdateAuthority : contrats et refus vérifiés (fixtures).");
    }
}
