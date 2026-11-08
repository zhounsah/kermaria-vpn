using System.Runtime.InteropServices;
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

    [StructLayout(LayoutKind.Sequential)]
    private struct BootEnvironment { public Guid BootIdentifier; public int FirmwareType; public ulong BootFlags; }
    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(int kind, out BootEnvironment information, int length, out int returned);

    internal static Guid CurrentBootId()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        int result = NtQuerySystemInformation(90, out var information, Marshal.SizeOf<BootEnvironment>(), out int returned);
        if (result != 0 || returned < Marshal.SizeOf<BootEnvironment>() || information.BootIdentifier == Guid.Empty)
            throw new InvalidDataException("Identité du démarrage indisponible");
        return information.BootIdentifier;
    }

    internal static void Capture(string staging, ApplyRecord launched, string profile, byte[]? profileDigest)
    {
        if (launched.Phase != "launching" || launched.ExitCode is not null ||
            profile is not ("LAB_ONLY" or "ACTIVE_CANDIDATE") ||
            (profile == "ACTIVE_CANDIDATE" ? profileDigest?.Length != 32 : profileDigest is not null))
            throw new InvalidDataException("Témoin préalable invalide");
        var witness = new RebootWitness("kermaria-reboot-witness-v1", launched.DeploymentId, launched.Version,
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
        if (witness.Schema != "kermaria-reboot-witness-v1" || witness.BootId == Guid.Empty ||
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
