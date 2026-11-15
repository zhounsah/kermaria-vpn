using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using System.Runtime.CompilerServices;
[assembly: InternalsVisibleTo("Kermaria.ProductionGuard.Tests")]

namespace Kermaria.ProductionMigration;

// This verifies a separately authorized, hash-pinned operator receipt. It neither
// creates approval nor substitutes for the Rust signed data-policy verification.
public static class ProductionGuard
{
    private static readonly string[] Gates = ["inventory", "backup_restore", "clone_native_lifecycle", "identity_cng_crl",
        "approved_data_policy", "windows_l3_e2e", "rollback_data_compatibility", "out_of_band_access", "clean_source", "legacy_msi_retirement"];
    private static readonly HashSet<string> ProtectedServices = new(StringComparer.OrdinalIgnoreCase)
        { "HTTP", "RemoteAccess", "SstpSvc", "W3SVC", "WAS", "IISADMIN" };
    internal static bool Hash(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);
    private static bool Trusted(SecurityIdentifier sid) => sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);

    private static void ProtectedPath(string path)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\") || path.AsSpan(2).Contains(':')) throw new InvalidDataException("Protected local receipt path required");
        var file = new FileInfo(path);
        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Receipt absent or redirected");
        void Check(FileSystemSecurity acl, bool ancestor = false)
        {
            var raw = new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0);
            if (raw.DiscretionaryAcl is null || acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner ||
                !(Trusted(owner) || ancestor && owner.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")) throw new InvalidDataException("Receipt owner/DACL not trusted");
            var writes = FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
            if (!ancestor) writes |= FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes;
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                if (rule.AccessControlType == AccessControlType.Allow && (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 &&
                    (rule.FileSystemRights & writes) != 0 && !(Trusted((SecurityIdentifier)rule.IdentityReference) || ancestor && rule.IdentityReference.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")) throw new InvalidDataException("Receipt path writable by untrusted principal");
        }
        Check(file.GetAccessControl());
        for (var dir = file.Directory; dir is not null; dir = dir.Parent)
        {
            if (!dir.Exists || (dir.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Receipt ancestor unsafe");
            var acl = dir.GetAccessControl();
            Check(acl, ancestor: true);
        }
    }
    internal static void Unique(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var property in element.EnumerateObject()) { if (!names.Add(property.Name)) throw new InvalidDataException("Duplicate receipt field"); Unique(property.Value); }
        }
        else if (element.ValueKind == JsonValueKind.Array) foreach (var child in element.EnumerateArray()) Unique(child);
    }
    internal static void Validate(JsonElement root, string target, string edition, string version, string packageHash,
        string machineFingerprint, DateTimeOffset now, Action<string, string> checkEvidence)
    {
        Unique(root);
        string Text(string name) => root.GetProperty(name).GetString() ?? "";
        if (Text("schema") != "kermaria-production-cutover-receipt-v1" || Text("scope") != "PRODUCTION_CUTOVER" ||
            Text("target") != target || Text("edition") != edition || Text("version") != version ||
            !Hash(packageHash) || !string.Equals(Text("packageSha256"), packageHash, StringComparison.OrdinalIgnoreCase) ||
            Text("machineFingerprint") != machineFingerprint || root.GetProperty("confirmedByUser").ValueKind != JsonValueKind.True)
            throw new InvalidDataException("Production receipt binding/confirmation invalid");
        var issued = root.GetProperty("issuedAtUtc").GetDateTimeOffset(); var expires = root.GetProperty("expiresAtUtc").GetDateTimeOffset();
        if (issued > now || expires <= now || expires <= issued || expires - issued > TimeSpan.FromHours(4)) throw new InvalidDataException("Production receipt expired or invalid");
        var required = Gates.Concat(edition == "server" ? ["tcp443_coexistence"] : Array.Empty<string>()).ToHashSet(StringComparer.Ordinal);
        foreach (var gate in root.GetProperty("matrix").EnumerateArray())
        {
            string name = gate.GetProperty("gate").GetString() ?? "";
            if (!required.Remove(name) || gate.GetProperty("status").GetString() != "GREEN" ||
                gate.GetProperty("scope").GetString() is not ("native_isolated_clone" or "production_readonly")) throw new InvalidDataException("Native gate absent, repeated or not GREEN");
            if (name is "clone_native_lifecycle" or "windows_l3_e2e" or "rollback_data_compatibility" or "tcp443_coexistence" or "legacy_msi_retirement")
                if (gate.GetProperty("scope").GetString() != "native_isolated_clone") throw new InvalidDataException("Clone qualification required");
            string digest = gate.GetProperty("sha256").GetString() ?? "";
            if (!Hash(digest)) throw new InvalidDataException("Evidence digest invalid");
            checkEvidence(gate.GetProperty("file").GetString() ?? "", digest);
        }
        if (required.Count != 0) throw new InvalidDataException("Native qualification gates missing");
        var seenServices = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var service in root.GetProperty("legacyServices").EnumerateArray())
        {
            string name = service.GetProperty("name").GetString() ?? "";
            if (!name.StartsWith("KermariaVpn", StringComparison.Ordinal) || name.Contains("SoftEther", StringComparison.OrdinalIgnoreCase) || ProtectedServices.Contains(name) || !seenServices.Add(name))
                throw new InvalidDataException("Protected/non-Kermaria service in receipt");
            if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name, false) ?? throw new InvalidDataException("Legacy service inventory changed");
            string image = (string?)key.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) ?? "";
            if (!string.Equals(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(image))), service.GetProperty("commandLineSha256").GetString(), StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Legacy service image changed after preflight");
        }
        if (seenServices.Count == 0) throw new InvalidDataException("Exact legacy inventory required");
    }
    public static void Verify(string receiptPath, string receiptSha256, string targetMachine, string edition, string version, string packageSha256)
    {
        if (!OperatingSystem.IsWindows() || edition is not ("client" or "server") || !Hash(receiptSha256)) throw new InvalidDataException("Production guard arguments invalid");
        if (!string.Equals(Environment.MachineName, targetMachine.Split('.')[0], StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Wrong target machine");
        ProtectedPath(receiptPath);
        using var input = new FileStream(receiptPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is < 2 or > 1048576) throw new InvalidDataException("Receipt size invalid");
        byte[] bytes = new byte[(int)input.Length]; input.ReadExactly(bytes);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes), Convert.FromHexString(receiptSha256))) throw new InvalidDataException("Receipt digest mismatch");
        using var machine = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography", false) ?? throw new InvalidDataException("Machine fingerprint unavailable");
        string fingerprint = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Environment.MachineName.ToUpperInvariant()+"\n"+(string?)machine.GetValue("MachineGuid"))));
        string directory = Path.GetDirectoryName(Path.GetFullPath(receiptPath))!;
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 8 });
        Validate(document.RootElement, targetMachine, edition, version, packageSha256, fingerprint, DateTimeOffset.UtcNow, (relative, digest) => {
            if (relative.Length > 128 || relative != Path.GetFileName(relative) || relative.Contains(':') || Path.GetExtension(relative) is not (".json" or ".txt")) throw new InvalidDataException("Evidence must be a local report filename");
            string path = Path.Combine(directory, relative); ProtectedPath(path);
            using var evidence = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (evidence.Length is < 1 or > 16777216 || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(evidence), Convert.FromHexString(digest))) throw new InvalidDataException("Evidence digest mismatch");
        });
    }
}
