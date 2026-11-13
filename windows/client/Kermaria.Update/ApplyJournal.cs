using System.Text.Json;

namespace Kermaria.Update;

// Caller must hold a machine-wide lock for the whole transaction and reporting cycle.
internal sealed class ApplyJournal : IApplyJournal
{
    private readonly string directory, statePath;
    private readonly Action<string> checkDirectory, checkFile;
    internal ApplyJournal(string directory, Action<string> checkDirectory, Action<string> checkFile)
    {
        this.directory = Path.GetFullPath(directory); this.checkDirectory = checkDirectory; this.checkFile = checkFile;
        statePath = Path.Combine(this.directory, "update-apply.v1.json");
    }
    public ApplyRecord? Read()
    {
        checkDirectory(directory);
        if (!File.Exists(statePath)) return null;
        checkFile(statePath);
        using var input = new FileStream(statePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 4096) throw new InvalidDataException("État de mise à jour invalide");
        using var document = JsonDocument.Parse(input);
        UpdateMetadata.NoDuplicates(document.RootElement);
        var record = JsonSerializer.Deserialize<ApplyRecord>(document.RootElement.GetRawText(), new JsonSerializerOptions
        { UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true });
        if (record is null || !Guid.TryParseExact(record.DeploymentId, "D", out _) ||
            !ProductVersion.TryParse(record.Version, out _) || record.PackageSha256 is null ||
            record.PackageSha256.Length != 64 || !record.PackageSha256.All(Uri.IsHexDigit) ||
            record.Phase is not ("launching" or "installer_returned" or "reboot_required" or "installer_failed" or "healthy" or "health_unverified" or "version_observed") ||
            (record.Phase == "launching" ? record.ExitCode is not null : record.ExitCode is null))
            throw new InvalidDataException("État de mise à jour invalide");
        return record;
    }
    public void Write(ApplyRecord record)
    {
        checkDirectory(directory);
        string temporary = Path.Combine(directory, ".update-apply-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                JsonSerializer.Serialize(output, record); output.Flush(true);
            }
            checkFile(temporary); checkDirectory(directory);
            if (File.Exists(statePath)) checkFile(statePath);
            File.Move(temporary, statePath, true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
}
