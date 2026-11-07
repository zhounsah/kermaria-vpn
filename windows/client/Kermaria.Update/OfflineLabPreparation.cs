using System.Security.Cryptography;

namespace Kermaria.Update;

public sealed partial class UpdateCoordinator
{
    // Same signed-order, replay, package signature and Authenticode checks as polling.
    // Fixed local inputs enable a clone test without contacting a server.
    internal static async Task StageOfflineLabAsync(string root, string staging)
    {
        ProtectedDirectory.Check(root); ProtectedDirectory.Check(staging);
        var config = UpdateServiceConfiguration.Load(root);
        using var metadata = UpdateServiceConfiguration.ImportKey(config.MetadataPublicKey);
        using var packageKey = UpdateServiceConfiguration.ImportKey(config.PackagePublicKey);
        var origin = new Uri(config.Origin);
        using var journal = new ReplayJournal(root, ReplayJournal.Binding(config.ClientId, origin, metadata.ExportSubjectPublicKeyInfo()));
        string inputOrder = Path.Combine(staging, "incoming-order.json"), inputPackage = Path.Combine(staging, "incoming.msi");
        ProtectedDirectory.CheckFile(inputOrder); ProtectedDirectory.CheckFile(inputPackage);
        using var orderFile = new FileStream(inputOrder, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (orderFile.Length is <= 0 or > UpdateMetadata.MaxEnvelopeBytes) throw new InvalidDataException("Ordre invalide");
        byte[] envelope = new byte[(int)orderFile.Length]; orderFile.ReadExactly(envelope);
        var state = journal.Read();
        var deployment = UpdateMetadata.Verify(envelope, metadata, config.ClientId, state.Sequence == 0 ? 0 : state.Sequence - 1, DateTimeOffset.UtcNow, origin);
        journal.Reserve(deployment.Sequence, deployment.DeploymentId, envelope);
        using var source = new FileStream(inputPackage, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.Asynchronous);
        await PackageDigest.VerifyAsync(source, deployment.Package, packageKey, CancellationToken.None);
        Authenticode.Verify(inputPackage, source, config.CodeSignerCertificateSha256);
        _ = UpdateMetadata.Verify(envelope, metadata, config.ClientId, deployment.Sequence - 1, DateTimeOffset.UtcNow, origin);
        ProtectedDirectory.Check(staging); ProtectedDirectory.CheckFile(inputPackage);
        string outputPackage = Path.Combine(staging, "package.msi"), outputOrder = Path.Combine(staging, "order.json");
        if (File.Exists(outputPackage) || File.Exists(outputOrder)) throw new InvalidDataException("Dépôt déjà occupé");
        using (var output = new FileStream(outputPackage, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, FileOptions.WriteThrough))
        { source.Position = 0; await source.CopyToAsync(output); output.Flush(true); }
        ProtectedDirectory.CheckFile(outputPackage);
        using (var output = new FileStream(outputOrder, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        { output.Write(envelope); output.Flush(true); }
        ProtectedDirectory.CheckFile(outputOrder);
    }
}
