using System.Security.Cryptography;
using System.Text.Json;

public static class UpdateGroupPolicyTests
{
    public static void Run()
    {
        static void Check(bool value, string message) { if (!value) throw new Exception(message); }
        static void Reject(Action action, string message) { try { action(); } catch (InvalidDataException) { return; } throw new Exception(message); }
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var foreignKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        SignedUpdateCatalog Sign<T>(T value, ECDsa signer) {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(value, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            return new(Convert.ToBase64String(bytes), Convert.ToBase64String(signer.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
        }
        var now = DateTimeOffset.UtcNow;
        var hashA = new string('a', 64); var hashB = new string('b', 64);
        var groups = new UpdateGroupPolicy("kermaria-update-groups-v1", "org-a", 2, now.AddMinutes(10), [new("pilot", ["client-a"])]);
        var machine = new UpdateMachinePolicy("kermaria-update-machine-policy-v1", "org-a", 1, now.AddMinutes(10), [new("client-a", hashA), new("client-b", hashB)]);
        var entries = new[] { new UpdateEnrollmentEntry("org-a", "client-a", Guid.NewGuid(), "approved", new string('c', 64), hashA, now.AddHours(1), now),
            new UpdateEnrollmentEntry("org-a", "client-b", Guid.NewGuid(), "approved", new string('d', 64), hashB, now.AddHours(1), now) };
        var signed = Sign(groups, key); var signedMachine = Sign(machine, key);
        string[] Resolve(SignedUpdateCatalog group, SignedUpdateCatalog policy, string org, long revision, string id, UpdateEnrollmentEntry[] registry, DateTimeOffset time) =>
            UpdateGroupPolicyContract.Resolve(group, policy, key, org, revision, id, registry, time);
        Check(Resolve(signed, signedMachine, "org-a", 2, "pilot", entries, now).SequenceEqual(["client-a"]), "Résolution incorrecte");
        Reject(() => Resolve(signed, signedMachine, "org-b", 2, "pilot", entries, now), "Organisation étrangère admise");
        Reject(() => Resolve(Sign(groups with { Organization = "org-b" }, key), signedMachine, "org-a", 2, "pilot", entries, now), "Groupe étranger admis");
        Reject(() => Resolve(signed, Sign(machine with { Organization = "org-b" }, key), "org-a", 2, "pilot", entries, now), "Politique machine étrangère admise");
        Reject(() => Resolve(signed, signedMachine, "org-a", 2, "pilot", [entries[0] with { Organization = "org-b" }], now), "Enrôlement étranger admis");
        Reject(() => Resolve(Sign(groups, foreignKey), signedMachine, "org-a", 2, "pilot", entries, now), "Signature étrangère admise");
        Reject(() => Resolve(signed, signedMachine, "org-a", 3, "pilot", entries, now), "Révision antérieure admise");
        Reject(() => Resolve(signed, signedMachine, "org-a", 2, "pilot", entries, now.AddMinutes(11)), "Groupe expiré admis");
        Reject(() => Resolve(signed, signedMachine, "org-a", 2, "missing", entries, now), "Groupe absent admis");
        Reject(() => Resolve(Sign(groups with { Groups = [new("pilot", ["client-a"]), new("pilot", ["client-b"])] }, key), signedMachine, "org-a", 2, "pilot", entries, now), "Groupes ambigus admis");
        Reject(() => Resolve(Sign(groups with { Groups = [new("pilot", ["client-a", "client-a"])] }, key), signedMachine, "org-a", 2, "pilot", entries, now), "Membre dupliqué admis");
        Reject(() => Resolve(signed, signedMachine, "org-a", 2, "pilot", [entries[0] with { State = "revoked" }], now), "Membre révoqué admis");
        Reject(() => Resolve(signed, Sign(machine with { Clients = [] }, key), "org-a", 2, "pilot", entries, now), "Membre sans autorisation admis");
        var removed = Sign(groups with { Revision = 3, Groups = [new("pilot", ["client-b"])] }, key);
        Check(Resolve(removed, signedMachine, "org-a", 3, "pilot", entries, now).SequenceEqual(["client-b"]), "Changement de groupe ignoré");
        Console.WriteLine("Groupes updater : signatures, appartenance et isolation vérifiées sur fixtures locales.");
    }
}
