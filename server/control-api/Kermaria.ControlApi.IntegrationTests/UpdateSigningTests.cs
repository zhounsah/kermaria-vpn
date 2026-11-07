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
        var groups = new UpdateGroupPolicy("kermaria-update-groups-v1", "org-lab", 1, now.AddMinutes(10), [new("pilot", ["client-1"])]);
        var groupBytes = JsonSerializer.SerializeToUtf8Bytes(groups, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        var signedGroups = LabSigningOperations.SignDocument(key, "groups", "org-lab", groupBytes, now);
        if (UpdateGroupPolicyContract.Verify(signedGroups, key, "org-lab", 1, now).Groups[0].Clients[0] != "client-1")
            throw new Exception("Groupes signés incohérents");
        try { LabSigningOperations.SignDocument(key, "groups", "org-other", groupBytes, now); throw new Exception("Groupes d'une autre organisation signés"); }
        catch (InvalidDataException) { }
        var rollout = new UpdateRollout("org-lab", package.Version, ["client-1"], now.AddMinutes(-1), 1, 1);
        var deploymentId = Guid.NewGuid();
        var deployment = UpdateAuthority.CreateDeployment(catalog, rollout, "client-1", 0, 1, deploymentId,
            new Uri("https://updates.example/package.msi"), now, now.AddMinutes(4), key);
        var orderBytes = JsonSerializer.SerializeToUtf8Bytes(deployment, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        var verifiedOrder = Kermaria.Update.UpdateMetadata.Verify(orderBytes, key, "client-1", 0, now, new Uri("https://updates.example/"));
        if (verifiedOrder.DeploymentId != deploymentId.ToString("D") || verifiedOrder.Version != package.Version ||
            verifiedOrder.Sequence != 1 || verifiedOrder.PackageSequence != package.Sequence ||
            verifiedOrder.Package.Sha256 != package.Sha256 || verifiedOrder.Package.Size != package.Size ||
            verifiedOrder.Package.Signature != package.Signature)
            throw new Exception("Ordre serveur refusé ou déformé par le client");
        try { Kermaria.Update.UpdateMetadata.Verify(orderBytes, key, "client-2", 0, now, new Uri("https://updates.example/")); throw new Exception("Autre destinataire accepté"); }
        catch (InvalidDataException) { }
        try { Kermaria.Update.UpdateMetadata.Verify(orderBytes, key, "client-1", 0, now, new Uri("https://other.example/")); throw new Exception("Autre origine acceptée"); }
        catch (InvalidDataException) { }
        try { LabSigningOperations.SignDocument(key, "catalog", "org-other", raw, now); throw new Exception("Organisation différente admise"); } catch (InvalidDataException) { }
        try { LabSigningOperations.SignPackage(wrong, new MemoryStream(bytes)); throw new Exception("Mauvaise courbe admise"); } catch (InvalidDataException) { }
        Console.WriteLine("Signature LAB_ONLY : paquet et catalogue éphémères vérifiés, Authenticode non contrôlé.");
    }
}
