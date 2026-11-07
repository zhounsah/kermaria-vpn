using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Update;

// A protected, durable marker makes an interrupted SCM transition visible to reconciliation.
internal sealed record AgentMaintenanceRecord(string DeploymentId, uint OriginalStartType);
internal sealed class AgentMaintenanceLease : IDisposable
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true };
    internal const string MarkerName = "agent-maintenance.v1.json";
    private readonly string markerPath;
    private readonly AgentMaintenanceRecord record;
    private readonly Func<uint> read;
    private readonly Action<uint> change;
    private readonly Action<string> checkDirectory, checkFile;
    private bool restored;

    private AgentMaintenanceLease(string markerPath, AgentMaintenanceRecord record, Func<uint> read, Action<uint> change,
        Action<string> checkDirectory, Action<string> checkFile)
    { this.markerPath = markerPath; this.record = record; this.read = read; this.change = change;
      this.checkDirectory = checkDirectory; this.checkFile = checkFile; }

    internal static AgentMaintenanceLease Begin(string staging, string deploymentId, Func<uint> read, Action<uint> change,
        Action<string> checkDirectory, Action<string> checkFile)
    {
        if (!Guid.TryParseExact(deploymentId, "D", out var id) || id == Guid.Empty)
            throw new InvalidDataException("Ordre de maintenance invalide");
        checkDirectory(staging);
        string marker = Path.Combine(staging, MarkerName);
        if (File.Exists(marker)) { checkFile(marker); throw new InvalidDataException("Maintenance précédente non résolue"); }
        uint original = read();
        if (original is not (3 or 4)) throw new InvalidDataException("Mode initial du service VPN invalide");
        var record = new AgentMaintenanceRecord(deploymentId, original);
        using (var output = new FileStream(marker, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        { JsonSerializer.Serialize(output, record, Json); output.Flush(true); }
        var lease = new AgentMaintenanceLease(marker, record, read, change, checkDirectory, checkFile);
        try
        {
            checkFile(marker); checkDirectory(staging);
            if (original == 3) change(4);
            if (read() != 4) throw new InvalidDataException("Maintenance SCM non confirmée");
            return lease;
        }
        catch
        {
            // A SCM call can change the start mode and then fail. Restore only when the
            // protected marker and the observed service state still match this lease.
            // An uncertain state keeps the marker and blocks another deployment.
            try { lease.Dispose(); }
            catch (Exception restoreError)
            {
                throw new InvalidDataException("Transition SCM incertaine ; maintenance à revoir", restoreError);
            }
            throw;
        }
    }

    public void Dispose()
    {
        if (restored) return;
        string staging = Path.GetDirectoryName(markerPath)!;
        checkDirectory(staging); checkFile(markerPath);
        AgentMaintenanceRecord? saved;
        using (var input = new FileStream(markerPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (input.Length is <= 0 or > 4096) throw new InvalidDataException("Marqueur de maintenance invalide");
            using var doc = JsonDocument.Parse(input); UpdateMetadata.NoDuplicates(doc.RootElement);
            saved = doc.Deserialize<AgentMaintenanceRecord>(Json);
        }
        if (saved != record) throw new InvalidDataException("Marqueur de maintenance modifié");
        uint current = read();
        if (current is not (3 or 4)) throw new InvalidDataException("Service VPN après MSI incertain");
        if (current != record.OriginalStartType) change(record.OriginalStartType);
        if (read() != record.OriginalStartType) throw new InvalidDataException("Restauration SCM non confirmée");
        File.Delete(markerPath);
        if (File.Exists(markerPath)) throw new InvalidDataException("Marqueur de maintenance non retiré");
        restored = true;
    }
}
