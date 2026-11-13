using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Update;

internal static class UpdateCatalogTests
{
    internal static void Run()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrong = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow;
        var package = new JsonObject { ["version"] = "0.1.2", ["sequence"] = 4, ["sha256"] = new string('a',64), ["size"] = 42, ["signature"] = "signed", ["revoked"] = false };
        var root = new JsonObject { ["organization"] = "org-lab", ["revision"] = 5, ["expiresAt"] = now.AddHours(1).ToString("O"), ["packages"] = new JsonArray(package) };
        byte[] Sign(JsonObject value) { var body = JsonSerializer.SerializeToUtf8Bytes(value); return JsonSerializer.SerializeToUtf8Bytes(new { payload = Convert.ToBase64String(body), signature = Convert.ToBase64String(key.SignData(body, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) }); }
        void Reject(Action action) { try { action(); throw new Exception("Catalogue invalide accepté"); } catch (InvalidDataException) { } }
        var envelope = Sign(root);
        var catalog = UpdateCatalog.Verify(envelope, key, "org-lab", now);
        var order = new Deployment("kermaria-update-deployment-v2", "client", Guid.NewGuid().ToString("D"), 7, 4, "0.1.2", now.AddMinutes(-1), now.AddMinutes(10), false, new Package("https://example.test/p", 42, new string('a', 64), "signed"));
        UpdateCatalog.RequirePackage(catalog, order, now);
        Reject(() => UpdateCatalog.Verify(envelope, wrong, "org-lab", now));
        Reject(() => UpdateCatalog.Verify(envelope, key, "other", now));
        Reject(() => UpdateCatalog.Verify(envelope, key, "org-lab", now.AddHours(2)));
        Reject(() => UpdateCatalog.RequirePackage(catalog, order with { Package = order.Package with { Sha256 = new string('b',64) } }, now));
        UpdateCatalog.RequirePackage(catalog, order with { Sequence = 8 }, now);
        Reject(() => UpdateCatalog.RequirePackage(catalog, order with { PackageSequence = 5 }, now));
        Reject(() => UpdateCatalog.RequirePackage(catalog, order with { Package = order.Package with { Signature = "other" } }, now));
        Reject(() => UpdateCatalog.RequirePackage(catalog, order with { Version = "0.1.3" }, now));
        Reject(() => UpdateCatalog.RequirePackage(catalog, order with { ExpiresAt = now.AddHours(2) }, now));
        var mixedCase = (JsonObject)root.DeepClone(); mixedCase["Organization"] = "other";
        try { UpdateCatalog.Verify(Sign(mixedCase), key, "org-lab", now); throw new Exception("Champ de casse ambiguë accepté"); }
        catch (JsonException) { }
        package["revoked"] = true;
        var revoked = UpdateCatalog.Verify(Sign(root), key, "org-lab", now);
        Reject(() => UpdateCatalog.RequirePackage(revoked, order, now));
        package["revoked"] = false;
        var duplicate = (JsonObject)package.DeepClone(); ((JsonArray)root["packages"]!).Add(duplicate);
        Reject(() => UpdateCatalog.Verify(Sign(root), key, "org-lab", now));
        string directory = Path.Combine(Path.GetTempPath(), "kvp-catalog-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            string binding = new string('B', 64), path = Path.Combine(directory, "update-catalog.v1");
            File.WriteAllText(path, "KVP-CATALOG-1\n" + binding + "\n0\n\n");
            var journal = new CatalogJournal(directory, binding, _ => { }, _ => { });
            journal.Reserve(5, envelope); journal.Reserve(5, envelope);
            Reject(() => journal.Reserve(4, envelope));
            Reject(() => journal.Reserve(5, [1, 2, 3]));
            new CatalogJournal(directory, binding, _ => { }, _ => { }).Reserve(6, [1, 2, 3]);
            Reject(() => journal.Reserve(5, envelope));
            File.WriteAllText(path, "corrupt"); Reject(() => journal.Reserve(7, envelope));
        }
        finally { Directory.Delete(directory, true); }
    }
}
