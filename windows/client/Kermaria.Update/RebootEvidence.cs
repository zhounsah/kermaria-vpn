using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Update;

// A pre-launch witness, not evidence that Windows Installer actually started or succeeded.
internal sealed record RebootWitness(string Schema, string DeploymentId, string Version, string PackageSha256,
    string ProductProfile, Guid BootId, string? ProfileSha256);

internal static class RebootEvidence
{
    internal const string FileName = "reboot-witness.v1.json";
    private static readonly JsonSerializerOptions Json = new()
    { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true };

    internal static Guid CurrentBootId()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        // The firmware BootIdentifier can persist across a Windows restart. The latest
        // Kernel-General/12 record identifies the actual OS start; no wall-clock estimate.
        try
        {
            var query = new EventLogQuery("System", PathType.LogName,
                "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12]]") { ReverseDirection = true };
            using var reader = new EventLogReader(query);
            using var record = reader.ReadEvent();
            if (record is null || record.Id != 12 || record.ProviderName != "Microsoft-Windows-Kernel-General" ||
                record.RecordId is not > 0 || record.TimeCreated is null)
                throw new InvalidDataException("Événement natif du démarrage indisponible");
            return BootEventIdentity(record.RecordId.Value, record.TimeCreated.Value.ToUniversalTime(), Environment.MachineName);
        }
        catch (EventLogException error) { throw new InvalidDataException("Journal natif du démarrage indisponible", error); }
    }

    internal static Guid BootEventIdentity(long recordId, DateTime startUtc, string machine)
    {
        if (recordId <= 0 || startUtc.Kind != DateTimeKind.Utc || startUtc == DateTime.MinValue || string.IsNullOrWhiteSpace(machine))
            throw new InvalidDataException("Événement natif du démarrage invalide");
        string identity = string.Join("\n", "kernel-general-12-v2", machine.ToUpperInvariant(),
            recordId.ToString(CultureInfo.InvariantCulture), startUtc.Ticks.ToString(CultureInfo.InvariantCulture));
        return new Guid(SHA256.HashData(Encoding.UTF8.GetBytes(identity)).AsSpan(0, 16));
    }

    internal static void Capture(string staging, ApplyRecord launched, string profile, byte[]? profileDigest)
    {
        if (launched.Phase != "launching" || launched.ExitCode is not null ||
            profile is not ("LAB_ONLY" or "ACTIVE_CANDIDATE") ||
            (profile == "ACTIVE_CANDIDATE" ? profileDigest?.Length != 32 : profileDigest is not null))
            throw new InvalidDataException("Témoin préalable invalide");
        var witness = new RebootWitness("kermaria-reboot-witness-v2", launched.DeploymentId, launched.Version,
            launched.PackageSha256, profile, CurrentBootId(), profileDigest is null ? null : Convert.ToHexString(profileDigest));
        ProtectedDirectory.Check(staging);
        string path = Path.Combine(staging, FileName);
        // CreateNew intentionally refuses a stale witness; no existing evidence is overwritten.
        using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        { JsonSerializer.Serialize(output, witness, Json); output.Flush(true); }
        ProtectedDirectory.CheckFile(path);
    }

    internal static RebootWitness Read(string staging, ApplyRecord record, string profile)
    {
        ProtectedDirectory.Check(staging);
        string path = Path.Combine(staging, FileName);
        ProtectedDirectory.CheckFile(path);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 4096) throw new InvalidDataException("Témoin de démarrage invalide");
        using var doc = JsonDocument.Parse(input); UpdateMetadata.NoDuplicates(doc.RootElement);
        var witness = doc.Deserialize<RebootWitness>(Json) ?? throw new InvalidDataException("Témoin absent");
        // Old firmware-based witnesses cannot prove a reboot; preserve them for review.
        if (witness.Schema != "kermaria-reboot-witness-v2" || witness.BootId == Guid.Empty ||
            witness.DeploymentId != record.DeploymentId || witness.Version != record.Version ||
            !string.Equals(witness.PackageSha256, record.PackageSha256, StringComparison.OrdinalIgnoreCase) ||
            witness.ProductProfile != profile || profile is not ("LAB_ONLY" or "ACTIVE_CANDIDATE") ||
            (profile == "ACTIVE_CANDIDATE" ? witness.ProfileSha256 is not { Length: 64 } || !witness.ProfileSha256.All(Uri.IsHexDigit) : witness.ProfileSha256 is not null))
            throw new InvalidDataException("Témoin non lié à la transaction");
        return witness;
    }

    internal static string Classify(ApplyRecord record, Guid previousBoot, Guid currentBoot)
    {
        if (previousBoot == Guid.Empty || currentBoot == Guid.Empty) return "boot_identity_unavailable";
        if (record.Phase == "launching") return "launching_ambiguous_manual_review";
        if (record.ExitCode is not (3010 or 1641) || record.Phase is not ("installer_returned" or "reboot_required"))
            return "not_a_reboot_result";
        return previousBoot == currentBoot ? "reboot_required_same_boot" : "reboot_observed_verification_required";
    }
}
