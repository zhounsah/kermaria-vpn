using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32;

namespace Kermaria.Update;

internal sealed record RebootQualificationConfig(string Schema, string Scope, string QualificationVmId);
internal sealed record RebootQualificationPolicy(string Schema, string Scope, string ClientId, string DeploymentId,
    long Sequence, string PackageSha256, string QualificationVmId, string Scenario, DateTimeOffset NotBefore, DateTimeOffset ExpiresAt);

// Qualification only. The machine-local setting is an additional opt-in, not a signing authority.
internal static class RebootQualification
{
    internal const string ConfigFile = "reboot-qualification-config.v1.json", PolicyFile = "reboot-qualification-policy.v1.json", AttemptFile = "reboot-qualification-attempt.v1.json";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    { PropertyNameCaseInsensitive = false, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, MaxDepth = 8 };

    internal static bool Configured(string staging) => File.Exists(Path.Combine(staging, ConfigFile)) || File.Exists(Path.Combine(staging, PolicyFile));

    internal static bool TryAuthorize(string staging, Deployment order, ECDsa signer, DateTimeOffset now)
    {
        if (!Configured(staging)) return false;
        ProtectedDirectory.Check(staging);
        byte[] configBytes = Read(staging, ConfigFile, 4096), policyBytes = Read(staging, PolicyFile, 16384);
        using var configDoc = JsonDocument.Parse(configBytes); UpdateMetadata.NoDuplicates(configDoc.RootElement);
        var config = configDoc.Deserialize<RebootQualificationConfig>(Json) ?? throw new InvalidDataException("Configuration de qualification absente");
        var policy = Verify(policyBytes, signer, order, config, ReadLocalVmId(), now);
        var apply = new ApplyJournal(staging, ProtectedDirectory.Check, ProtectedDirectory.CheckFile).Read() ?? throw new InvalidDataException("Journal de lancement absent");
        if (apply.Phase != "launching" || apply.DeploymentId != order.DeploymentId || apply.Version != order.Version ||
            !string.Equals(apply.PackageSha256, order.Package.Sha256, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Lancement non lié à l'ordre");
        var witness = RebootEvidence.Read(staging, apply, UpdateProductProfile.Active.Mode);
        if (witness.BootId != RebootEvidence.CurrentBootId()) throw new InvalidDataException("Boot de lancement différent");
        string attempt = Path.Combine(staging, AttemptFile);
        // Persist before allowing process creation. No retry after an interrupted launch.
        using (var output = new FileStream(attempt, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        { JsonSerializer.Serialize(output, new { policy.DeploymentId, policy.Sequence, policy.QualificationVmId, witness.BootId, PolicySha256 = Convert.ToHexString(SHA256.HashData(policyBytes)) }, Json); output.Flush(true); }
        ProtectedDirectory.CheckFile(attempt);
        return true;
    }

    internal static RebootQualificationPolicy Verify(byte[] envelope, ECDsa signer, Deployment order, RebootQualificationConfig config, Guid localVmId, DateTimeOffset now)
    {
        if (signer.KeySize != 256 || signer.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7" || envelope.Length is 0 or > 16384)
            throw new InvalidDataException("Clé ou politique de qualification invalide");
        using var outer = JsonDocument.Parse(envelope); UpdateMetadata.NoDuplicates(outer.RootElement);
        var root = outer.RootElement;
        if (root.ValueKind != JsonValueKind.Object || root.EnumerateObject().Count() != 2 ||
            !root.TryGetProperty("payload", out var payloadNode) || !root.TryGetProperty("signature", out var signatureNode) ||
            payloadNode.ValueKind != JsonValueKind.String || signatureNode.ValueKind != JsonValueKind.String)
            throw new InvalidDataException("Enveloppe de qualification invalide");
        byte[] payload, signature;
        try { payload = Convert.FromBase64String(payloadNode.GetString()!); signature = Convert.FromBase64String(signatureNode.GetString()!); }
        catch (FormatException e) { throw new InvalidDataException("Encodage de politique invalide", e); }
        if (payload.Length is 0 or > 8192 || signature.Length != 64 ||
            !signer.VerifyData(payload, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw new InvalidDataException("Signature de qualification refusée");
        using var doc = JsonDocument.Parse(payload); UpdateMetadata.NoDuplicates(doc.RootElement);
        var policy = doc.Deserialize<RebootQualificationPolicy>(Json) ?? throw new InvalidDataException("Politique absente");
        if (config.Schema != "kermaria-reboot-qualification-config-v1" || config.Scope != "LAB_ONLY" ||
            !Guid.TryParseExact(config.QualificationVmId, "D", out var configured) || configured == Guid.Empty || localVmId == Guid.Empty || configured != localVmId ||
            policy.Schema != "kermaria-reboot-qualification-v1" || policy.Scope != "LAB_ONLY" || policy.Scenario != "1641" ||
            !Guid.TryParseExact(policy.QualificationVmId, "D", out var target) || target != configured ||
            policy.ClientId != order.ClientId || policy.DeploymentId != order.DeploymentId || policy.Sequence != order.Sequence ||
            !string.Equals(policy.PackageSha256, order.Package.Sha256, StringComparison.OrdinalIgnoreCase) ||
            policy.NotBefore >= policy.ExpiresAt || policy.ExpiresAt - policy.NotBefore > TimeSpan.FromHours(2) || now < policy.NotBefore || now >= policy.ExpiresAt)
            throw new InvalidDataException("Qualification non autorisée pour cette transaction ou cette VM");
        return policy;
    }

    private static byte[] Read(string directory, string name, int max)
    {
        string path = Path.Combine(directory, name); ProtectedDirectory.CheckFile(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is <= 0 || file.Length > max) throw new InvalidDataException("Fichier de qualification invalide");
        var bytes = new byte[(int)file.Length]; file.ReadExactly(bytes); return bytes;
    }

    private static Guid ReadLocalVmId()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var bios = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS", false);
        if (!string.Equals(bios?.GetValue("SystemManufacturer") as string, "Microsoft Corporation", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(bios?.GetValue("SystemProductName") as string, "Virtual Machine", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Système Hyper-V invité non confirmé");
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters", false);
        if (key?.GetValue("VirtualMachineId", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not string text ||
            !Guid.TryParse(text, out var id) || id == Guid.Empty) throw new InvalidDataException("Identité Hyper-V invitée indisponible");
        return id;
    }
}
