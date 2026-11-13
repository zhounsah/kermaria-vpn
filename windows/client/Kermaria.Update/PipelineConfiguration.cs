using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Update;

internal sealed record PipelineConfiguration(string Schema, string Mode, string Organization, string CatalogPublicKey,
    bool? ManageAgentService = null)
{
    internal bool ManagedMaintenance => Schema == "kermaria-update-pipeline-v2" && ManageAgentService == true;
    internal static PipelineConfiguration Load(string root) => Load(root, "LAB_ONLY");
    internal static PipelineConfiguration Load(string root, string expectedMode)
    {
        ProtectedDirectory.Check(root);
        string path = Path.Combine(root, "update-pipeline.json"); ProtectedDirectory.CheckFile(path);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 8192) throw new InvalidDataException("Configuration du pipeline invalide");
        using var doc = JsonDocument.Parse(input); UpdateMetadata.NoDuplicates(doc.RootElement);
        var config = doc.Deserialize<PipelineConfiguration>(new JsonSerializerOptions(JsonSerializerDefaults.Web)
        { PropertyNameCaseInsensitive = false, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true }) ?? throw new InvalidDataException("Configuration absente");
        config.Validate(expectedMode);
        return config;
    }
    internal void Validate(string expectedMode = "LAB_ONLY")
    {
        if (!((Schema == "kermaria-update-pipeline-v1" && ManageAgentService is null) ||
              (Schema == "kermaria-update-pipeline-v2" && ManageAgentService == true)) || Mode != expectedMode || expectedMode is not ("LAB_ONLY" or "ACTIVE_CANDIDATE") ||
            Organization is null || Organization.Length is < 1 or > 128 ||
            !Organization.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.')) throw new InvalidDataException("Configuration de pipeline refusée");
        using var key = UpdateServiceConfiguration.ImportKey(CatalogPublicKey);
    }
    internal string Binding() => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("KVP-CATALOG-1\n" + Organization + "\n" + CatalogPublicKey)));
}

public static class PipelineConfigurationBridge
{
    public static string InitializeCatalog(string directory) => InitializeCatalog(directory, false);
    public static string InitializeCatalog(string directory, bool active)
    {
        var config = UpdateServiceConfiguration.Load(directory);
        var pipeline = PipelineConfiguration.Load(directory, active ? "ACTIVE_CANDIDATE" : "LAB_ONLY");
        using var metadata = UpdateServiceConfiguration.ImportKey(config.MetadataPublicKey);
        using var replay = new ReplayJournal(directory, ReplayJournal.Binding(config.ClientId, new Uri(config.Origin), metadata.ExportSubjectPublicKeyInfo()));
        CatalogJournal.Initialize(directory, pipeline.Binding());
        return "Journal catalogue initialisé ; aucune installation effectuée.";
    }
}

// The exclusive replay-journal lock is held by the caller. Missing state fails closed.
internal sealed class CatalogJournal(string directory, string binding, Action<string> checkDir, Action<string> checkFile)
{
    private string PathName => Path.Combine(directory, "update-catalog.v1");
    internal static void Initialize(string directory, string binding)
    {
        ProtectedDirectory.Check(directory);
        string path = Path.Combine(directory, "update-catalog.v1");
        using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        { var data = Encoding.UTF8.GetBytes("KVP-CATALOG-1\n" + binding + "\n0\n\n"); output.Write(data); output.Flush(true); }
        ProtectedDirectory.CheckFile(path);
    }
    internal void Reserve(long revision, byte[] envelope)
    {
        checkDir(directory); checkFile(PathName);
        string[] lines;
        using (var input = new FileStream(PathName, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (input.Length is <= 0 or > 512) throw new InvalidDataException("Journal catalogue invalide");
            using var reader = new StreamReader(input, new UTF8Encoding(false, true)); lines = reader.ReadToEnd().Split('\n');
        }
        if (lines.Length != 5 || lines[0] != "KVP-CATALOG-1" || lines[1] != binding || lines[4] != "" ||
            !long.TryParse(lines[2], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out long previous) || previous < 0 ||
            (previous == 0 ? lines[3] != "" : lines[3].Length != 64 || !lines[3].All(Uri.IsHexDigit))) throw new InvalidDataException("Journal catalogue corrompu");
        var digest = Convert.ToHexString(SHA256.HashData(envelope));
        if (revision == previous && digest == lines[3]) return;
        if (revision <= previous) throw new InvalidDataException("Rejeu ou collision catalogue");
        string temp = Path.Combine(directory, ".catalog-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            { var bytes = Encoding.UTF8.GetBytes($"KVP-CATALOG-1\n{binding}\n{revision}\n{digest}\n"); output.Write(bytes); output.Flush(true); }
            checkFile(temp); checkDir(directory); checkFile(PathName); File.Move(temp, PathName, true);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }
}
