using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;

internal static class Dev2SplitRootEvidence
{
    const string ControlAssembly = "api/Kermaria.ControlApi.dll";
    const string Daemon = "site-to-site/Kermaria.SiteIpsec.exe";

    internal static void Run(string enginePath, string managementPath)
    {
        using var engine = ReadManifest(enginePath,
            "9EF660403F7ABA40278EEDCDF32FF43DD7C7E16DF9B3970DCCE20BA5CB25047C",
            "3C07F2E75A726E5F0A5986F3AD95413259D318F0D555B9C810C55E28B0FE9DED");
        using var management = ReadManifest(managementPath,
            "E4288B51C84CEFF924BC7DF5C82CA5636CA95E40E992BB56D2F24AC6CDD06973",
            "E8B33580BABDBA61A4798C8AD92344C8A0A983750165893CB795E6110767B434");
        var installed = EngineProvisionApi.ReadRecoveryInventory(engine.RootElement);
        var candidate = EngineProvisionApi.ReadRecoveryInventory(management.RootElement);
        var changed = candidate.Keys.Union(installed.Keys, StringComparer.OrdinalIgnoreCase)
            .Where(path => !candidate.TryGetValue(path, out var a) ||
                !installed.TryGetValue(path, out var b) || a != b)
            .Order(StringComparer.Ordinal).ToArray();
        if (installed.Count != 2392 || candidate.Count != 2392 ||
            !changed.SequenceEqual([ControlAssembly, Daemon]))
            throw new InvalidDataException("Unexpected reviewed inventory");
        if (EngineProvisionApi.EquivalentRecoveryRelease(engine.RootElement, installed, management.RootElement, candidate))
            throw new InvalidDataException("Exact DEV2 pair should be refused by the existing predicate");
        var oneDifference = new Dictionary<string, (long Bytes, string Hash)>(candidate, candidate.Comparer)
        {
            [Daemon] = installed[Daemon]
        };
        if (!EngineProvisionApi.EquivalentRecoveryRelease(engine.RootElement, installed, management.RootElement, oneDifference))
            throw new InvalidDataException("Existing DLL-only positive control should be accepted");
        if (!EngineProvisionApi.EquivalentRecoveryRelease(engine.RootElement, installed, engine.RootElement, installed))
            throw new InvalidDataException("Identical release positive control should be accepted");
        Console.WriteLine("Exact DEV2 archives: 2392 files each, DLL plus daemon differ; equivalence refused.");
        Console.WriteLine("Controls: identical release and synthetic DLL-only inventory accepted by the predicate.");
    }

    private static JsonDocument ReadManifest(string path, string archiveHash, string manifestHash)
    {
        using var stream = File.OpenRead(path);
        if (Convert.ToHexString(SHA256.HashData(stream)) != archiveHash)
            throw new InvalidDataException("Archive digest differs");
        stream.Position = 0;
        using var zip = new ZipArchive(stream, ZipArchiveMode.Read);
        using var entry = zip.GetEntry("manifest.json")!.Open();
        using var bytes = new MemoryStream();
        entry.CopyTo(bytes);
        if (Convert.ToHexString(SHA256.HashData(bytes.GetBuffer().AsSpan(0, checked((int)bytes.Length)))) != manifestHash)
            throw new InvalidDataException("Manifest digest differs");
        bytes.Position = 0;
        return JsonDocument.Parse(bytes);
    }
}
