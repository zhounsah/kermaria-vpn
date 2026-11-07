using System.Security.Cryptography;
using System.Text;

public static class UpdateAuthorityTests
{
    public static void Run() {
        static void Check(bool ok, string why) { if (!ok) throw new InvalidOperationException(why); }
        static void Reject(Action action, string why) { try { action(); } catch (InvalidDataException) { return; } throw new InvalidOperationException(why); }
        using var catalogKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var packageKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow; var bytes = Encoding.UTF8.GetBytes("fixture: ceci n'est pas un MSI");
        var hash = SHA256.HashData(bytes);
        var package = new UpdatePackage("0.1.0-rc2", 2, Convert.ToHexStringLower(hash), bytes.Length, Convert.ToBase64String(packageKey.SignHash(hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)), false);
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
        var rollout = new UpdateRollout("org-lab", package.Version, ["a", "b", "c"], now.AddMinutes(10), 2, 30);
        Check(!UpdateAuthority.IsEligible(rollout, checkedCatalog, "a", 1, now), "calendrier");
        Check(UpdateAuthority.IsEligible(rollout, checkedCatalog, "b", 1, now.AddMinutes(10)), "premier lot");
        Check(!UpdateAuthority.IsEligible(rollout, checkedCatalog, "c", 1, now.AddMinutes(39)), "lot suivant différé");
        Check(UpdateAuthority.IsEligible(rollout, checkedCatalog, "c", 1, now.AddMinutes(40)), "lot suivant");
        Check(!UpdateAuthority.IsEligible(rollout, checkedCatalog, "a", 2, now.AddMinutes(11)), "anti rollback");
        Check(!UpdateAuthority.IsEligible(rollout, checkedCatalog, "other", 1, now.AddMinutes(11)), "cible étrangère");
        Check(!UpdateAuthority.IsEligible(rollout, checkedCatalog with { Packages = [package with { Revoked = true }] }, "a", 1, now.AddMinutes(11)), "version révoquée");
        Console.WriteLine("UpdateAuthority : contrats et refus vérifiés (fixtures).");
    }
}
