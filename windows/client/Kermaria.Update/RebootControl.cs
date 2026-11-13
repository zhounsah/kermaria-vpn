using System.Diagnostics;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Update;

internal sealed record RebootRequest(string Schema, string DeploymentId, Guid BootId);

// An explicit local administrator request is required. A signed deployment is not,
// by itself, authority to restart the machine. The service checks order binding again.
public static class RebootControl
{
    internal const string RequestFile = "reboot-request.v1.json", AttemptFile = "reboot-attempt.v1.json";
    private static readonly JsonSerializerOptions Json = new()
    { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true };

    public static string RequestActive()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) throw new UnauthorizedAccessException("Administrateur requis");
        string staging = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "ActiveUpdate", "ApplyLab");
        return ApplyMutex.Run(() => Task.FromResult(RequestLocked(staging)));
    }

    private static string RequestLocked(string staging)
    {
        ProtectedDirectory.Check(staging);
        var journal = new ApplyJournal(staging, ProtectedDirectory.Check, ProtectedDirectory.CheckFile);
        var record = journal.Read() ?? throw new InvalidDataException("Transaction absente");
        if (!Requestable(record))
            throw new InvalidDataException("Aucun redémarrage 3010 en attente");
        var witness = RebootEvidence.Read(staging, record, UpdateProductProfile.Active.Mode);
        if (RebootEvidence.CurrentBootId() != witness.BootId) throw new InvalidDataException("Un nouveau démarrage est déjà observé");
        if (File.Exists(Path.Combine(staging, AttemptFile))) throw new InvalidDataException("Tentative de redémarrage déjà journalisée");
        WriteNew(staging, RequestFile, new RebootRequest("kermaria-reboot-request-v1", record.DeploymentId, witness.BootId));
        return "reboot_request_recorded";
    }

    internal static bool TryStartRequested(string staging, ApplyRecord record, RebootWitness witness, Guid boot)
    {
        string path = Path.Combine(staging, RequestFile);
        if (!File.Exists(path)) return false;
        ProtectedDirectory.Check(staging); ProtectedDirectory.CheckFile(path);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 4096) throw new InvalidDataException("Demande de redémarrage invalide");
        using var doc = JsonDocument.Parse(input); UpdateMetadata.NoDuplicates(doc.RootElement);
        var request = doc.Deserialize<RebootRequest>(Json) ?? throw new InvalidDataException("Demande absente");
        if (request.Schema != "kermaria-reboot-request-v1" || request.DeploymentId != record.DeploymentId ||
            request.BootId != witness.BootId || boot != witness.BootId || record.ExitCode != 3010)
            throw new InvalidDataException("Demande de redémarrage non liée");
        if (File.Exists(Path.Combine(staging, AttemptFile))) return false;
        // Write before process creation: an interrupted start is ambiguous and is never retried automatically.
        WriteNew(staging, AttemptFile, request);
        using var process = Process.Start(CreateShutdownStartInfo()) ?? throw new IOException("Commande de redémarrage indisponible");
        return true;
    }

    internal static bool Requestable(ApplyRecord record) => record.ExitCode == 3010 && record.Phase is "installer_returned" or "reboot_required";

    internal static ProcessStartInfo CreateShutdownStartInfo()
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "shutdown.exe"))
        { UseShellExecute = false, CreateNoWindow = true };
        // A nonzero /t implicitly forces applications closed. Use zero and never pass /f.
        foreach (string arg in new[] { "/r", "/t", "0", "/d", "p:4:1", "/c", "Kermaria VPN : redémarrage demandé par un administrateur après mise à jour" })
            start.ArgumentList.Add(arg);
        return start;
    }

    private static void WriteNew(string directory, string name, RebootRequest record)
    {
        ProtectedDirectory.Check(directory);
        string path = Path.Combine(directory, name);
        using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        { JsonSerializer.Serialize(output, record, Json); output.Flush(true); }
        ProtectedDirectory.CheckFile(path);
    }
}
