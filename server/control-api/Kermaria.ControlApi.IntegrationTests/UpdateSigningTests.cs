using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

public static class UpdateSigningTests
{
    public static void Run() {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrong = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var bytes = Encoding.UTF8.GetBytes("fixture de paquet");
        var signature = LabSigningOperations.SignPackage(key, new MemoryStream(bytes));
        if (signature.Authenticode != "not_checked") throw new Exception("Authenticode fictif");
        var package = new UpdatePackage("0.1.2", 1, signature.Sha256, signature.Size, signature.Signature, false);
        UpdateAuthority.VerifyPackage(new MemoryStream(bytes), package, key);
        var now=DateTimeOffset.UtcNow;
        var catalog = new UpdateCatalog("org-lab", 1, now.AddMinutes(5), [package]);
        var raw = JsonSerializer.SerializeToUtf8Bytes(catalog, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        var signed = LabSigningOperations.SignDocument(key, "catalog", "org-lab", raw, now);
        if (UpdateAuthority.Verify(signed, key, "org-lab", 1, now).Packages[0].Sha256 != signature.Sha256) throw new Exception("Catalogue signé incohérent");
        try { LabSigningOperations.SignDocument(key, "catalog", "org-other", raw, now); throw new Exception("Organisation différente admise"); } catch (InvalidDataException) { }
        try { LabSigningOperations.SignPackage(wrong, new MemoryStream(bytes)); throw new Exception("Mauvaise courbe admise"); } catch (InvalidDataException) { }
        Console.WriteLine("Signature LAB_ONLY : paquet et catalogue éphémères vérifiés, Authenticode non contrôlé.");
    }
}
