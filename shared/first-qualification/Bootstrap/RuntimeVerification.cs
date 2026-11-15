using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Kermaria.FirstQualification;

public static class RuntimeVerification
{
    public const string CodeSignerSha256 = "C1F8B690188BE9E0AE5583E7168B4A30BA73CE5AB4873A2E754DEA60FF992CD4";
    public static void Protected(string path)
    {
        if (!OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\") || path.AsSpan(2).Contains(':')) throw new InvalidDataException("Protected local path required");
        FileSystemInfo? item = new FileInfo(path);
        bool first = true;
        while (item is not null)
        {
            if (!item.Exists || (item.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Missing or redirected protected path");
            FileSystemSecurity acl = item is DirectoryInfo dir ? dir.GetAccessControl() : ((FileInfo)item).GetAccessControl();
            bool Trusted(SecurityIdentifier sid) => sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
                !first && sid.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
            var raw = new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0);
            if (raw.DiscretionaryAcl is null || acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !Trusted(owner)) throw new InvalidDataException("Untrusted owner or null DACL");
            var writes = FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
            if (first) writes |= FileSystemRights.Write;
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                if (rule.AccessControlType == AccessControlType.Allow && (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 && (rule.FileSystemRights & writes) != 0 && !Trusted((SecurityIdentifier)rule.IdentityReference)) throw new InvalidDataException("Untrusted write/delete access");
            item = item is DirectoryInfo directory ? directory.Parent : ((FileInfo)item).Directory;
            first = false;
        }
    }
    public static byte[] BoundFile(string path, string hash, long limit = 1048576)
    {
        if (!BenchAuthorization.Hash(hash)) throw new InvalidDataException("SHA256 required");
        Protected(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is < 1 || file.Length > limit) throw new InvalidDataException("Bounded protected file required");
        byte[] bytes = new byte[checked((int)file.Length)]; file.ReadExactly(bytes);
        if (!string.Equals(Convert.ToHexString(SHA256.HashData(bytes)), hash, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Evidence hash mismatch");
        return bytes;
    }
    public static GuestObservation Observe(string role)
    {
        BenchAuthorization.RejectProduction(Environment.MachineName);
        var known = BenchAuthorization.Identity(role);
        // Constant read-only query. No tasks, services, stores, IP or routes changed.
        string script = " $ErrorActionPreference='Stop';$c=Get-CimInstance Win32_ComputerSystem;$u=Get-CimInstance Win32_ComputerSystemProduct;" +
            "$nic=@(Get-NetAdapter|Where-Object{$_.MacAddress.Replace('-','') -eq $env:KVP_FQ_MAC});if($nic.Count -ne 1 -or $nic[0].Status -ne 'Up'){throw 'Expected unique bench NIC unavailable'};" +
            "$idx=$nic[0].ifIndex;$v4=@(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction Stop|ForEach-Object IPAddress);" +
            "$routes=@(Get-NetRoute -InterfaceIndex $idx -ErrorAction Stop);$forward=@(Get-NetIPInterface -InterfaceIndex $idx|Where-Object{$_.Forwarding -eq 'Enabled'});" +
            "$v6=@(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv6|Where-Object{$_.IPAddress -notlike 'fe80:*'});" +
            "[ordered]@{Name=$env:COMPUTERNAME;SmbiosUuid=$u.UUID;Manufacturer=$c.Manufacturer;Model=$c.Model;Ipv4Addresses=$v4;DefaultRoutePresent=(@($routes|Where-Object{$_.DestinationPrefix -in @('0.0.0.0/0','::/0')}).Count -ne 0);ForwardingEnabled=($forward.Count -ne 0);NonLinkLocalIpv6Present=($v6.Count -ne 0);KermariaServiceNames=@(Get-Service|Where-Object{$_.Name -like 'Kermaria*'}|ForEach-Object Name)}|ConvertTo-Json -Compress";
        var info = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"System32\WindowsPowerShell\v1.0\powershell.exe")) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string arg in new[] { "-NoProfile", "-NonInteractive", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(script)) }) info.ArgumentList.Add(arg);
        info.Environment["KVP_FQ_MAC"] = known.Mac;
        using var child = Process.Start(info) ?? throw new IOException("Guest observer unavailable");
        var output = child.StandardOutput.ReadToEndAsync(); var error = child.StandardError.ReadToEndAsync();
        if (!child.WaitForExit(10000)) { child.Kill(true); throw new TimeoutException("Guest observer timed out"); }
        string json = output.GetAwaiter().GetResult(); _ = error.GetAwaiter().GetResult();
        if (child.ExitCode != 0 || json.Length > 65536) throw new InvalidDataException("Native read-only guest observation failed");
        return JsonSerializer.Deserialize<GuestObservation>(json) ?? throw new InvalidDataException("Guest observation missing");
    }
    public static (JsonDocument Receipt, BenchDecision Decision) Verify(string receiptPath, string receiptHash, string package, string target, string role)
    {
        // This check is before any file, WMI, key or journal access.
        BenchAuthorization.RejectProduction(Environment.MachineName);
        if (!string.Equals(Environment.MachineName, target, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Qualification target mismatch");
        byte[] bytes = BoundFile(receiptPath, receiptHash);
        var receipt = JsonDocument.Parse(bytes);
        try
        {
            var root = receipt.RootElement; BenchAuthorization.Unique(root);
            var evidence = root.GetProperty("hostObservation");
            using var host = JsonDocument.Parse(BoundFile(evidence.GetProperty("path").GetString()!, evidence.GetProperty("sha256").GetString()!));
            var owner = root.GetProperty("ownerAuthorization");
            _ = BoundFile(owner.GetProperty("approvalRecordPath").GetString()!, owner.GetProperty("approvalRecordSha256").GetString()!);
            Protected(package);
            using var file = new FileStream(package, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (file.Length is < 1 or > 1073741824) throw new InvalidDataException("Bounded qualification package required");
            string packageHash = Convert.ToHexString(SHA256.HashData(file));
            if (root.GetProperty("purpose").GetString() == "components")
            {
                if (!string.Equals(Path.GetExtension(package), ".msi", StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Signed first-qualification component MSI required");
                UpdatePackageAuthenticode.Verify(package, file, CodeSignerSha256);
            }
            var decision = BenchAuthorization.Validate(root, host.RootElement, Observe(role), packageHash, DateTimeOffset.UtcNow);
            if (decision.Role != role) throw new InvalidDataException("Qualification role mismatch");
            if (root.GetProperty("purpose").GetString() == "data" && decision.Missing.Length == 0)
                foreach (var item in root.GetProperty("dataPrerequisites").EnumerateObject())
                    if (item.Value.TryGetProperty("evidencePath", out var path)) _ = BoundFile(path.GetString()!, item.Value.GetProperty("evidenceSha256").GetString()!);
            return (receipt, decision);
        }
        catch { receipt.Dispose(); throw; }
    }
    public static string BoundPublicFile(JsonElement item, string pathName, string hashName)
    {
        string path = item.GetProperty(pathName).GetString() ?? throw new InvalidDataException("Public file missing");
        _ = BoundFile(path, item.GetProperty(hashName).GetString() ?? "");
        return path;
    }
    public static void RequireDataPolicy(JsonElement root, JsonElement config, bool requireExistingJournal = true)
    {
        // These are PUBLIC policy artifacts. No journal secret/key is read here.
        string policyPath = BoundPublicFile(root, "policyPath", "policySha256");
        string signaturePath = BoundPublicFile(root, "policySignaturePath", "policySignatureSha256");
        string publicPath = BoundPublicFile(root, "policyPublicKeyPath", "policyPublicKeySha256");
        bool productionAuthority = BenchAuthorization.BindPolicyAuthority(root, config);
        byte[]? checkpointBytes = null;
        if (productionAuthority)
        {
            var authority = root.GetProperty("productionAuthority");
            _ = BoundFile(authority.GetProperty("historyPath").GetString()!, authority.GetProperty("historySha256").GetString()!, 16 * 1024 * 1024);
            _ = BoundFile(authority.GetProperty("trustAnchorPath").GetString()!, authority.GetProperty("trustAnchorSha256").GetString()!, 65536);
            checkpointBytes = BoundFile(authority.GetProperty("checkpointPath").GetString()!, authority.GetProperty("checkpointSha256").GetString()!, 4096);
        }
        if (new FileInfo(signaturePath).Length != 64 || new FileInfo(publicPath).Length != 32) throw new InvalidDataException("Policy signature/key size invalid");
        using var policy = JsonDocument.Parse(File.ReadAllBytes(policyPath)); BenchAuthorization.Unique(policy.RootElement);
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (policy.RootElement.GetProperty("lab_only").ValueKind != JsonValueKind.False ||
            policy.RootElement.GetProperty("issued_at").GetInt64() > now || policy.RootElement.GetProperty("expires_at").GetInt64() <= now)
            throw new InvalidDataException("Current independently issued data policy required; expired LAB rev2 is not admission");
        if (!policy.RootElement.GetProperty("revoked_subjects").EnumerateArray().Any(x => x.GetString() == "f2bbbd5b73e5d6ce53411ac313b0f373fd34187bc91b0d94b19ce5f76668dcd0"))
            throw new InvalidDataException("Known historical revocation removed; qualification cannot reinstate it");
        if (policy.RootElement.GetProperty("organization_id").GetString() != config.GetProperty("policy_organization").GetString() ||
            config.GetProperty("policy_document").GetString() != policyPath || config.GetProperty("policy_signature").GetString() != signaturePath || config.GetProperty("policy_public_key").GetString() != publicPath)
            throw new InvalidDataException("Approved policy/config binding differs");
        // The Rust inspector verifies the public chain before the real engine opens the HMAC store.
        // This controller never reads, creates, resets or populates journal material.
        bool initialize = root.TryGetProperty("initializeNewProductionJournal", out var optIn) && optIn.ValueKind == JsonValueKind.True;
        if (!requireExistingJournal && root.TryGetProperty("initializeNewProductionJournal", out var clientOptIn) &&
            clientOptIn.ValueKind != JsonValueKind.False)
            throw new InvalidDataException("Journal initialization is server-only");
        if (requireExistingJournal)
        {
            string journalPath = config.GetProperty("policy_state").GetString() ?? ""; Protected(journalPath);
            string keyPath = config.GetProperty("policy_journal_key").GetString() ?? ""; Protected(keyPath);
            long policyRevision = 0, checkpointRevision = 0;
            if (initialize && checkpointBytes is not null)
            {
                using var checkpoint = JsonDocument.Parse(checkpointBytes); BenchAuthorization.Unique(checkpoint.RootElement);
                policyRevision = policy.RootElement.GetProperty("revision").GetInt64();
                checkpointRevision = checkpoint.RootElement.GetProperty("revision").GetInt64();
            }
            if (!BenchAuthorization.JournalStateAllowed(root, productionAuthority, policyRevision, checkpointRevision,
                    new FileInfo(journalPath).Length, new FileInfo(keyPath).Length))
                throw new InvalidDataException("Journal material or explicit new-production genesis conditions invalid");
        }
    }
    public static void RevalidateContext(JsonElement root)
    {
        BenchAuthorization.RejectProduction(Environment.MachineName);
        var evidence = root.GetProperty("hostObservation");
        using var host = JsonDocument.Parse(BoundFile(evidence.GetProperty("path").GetString()!, evidence.GetProperty("sha256").GetString()!));
        var decision = BenchAuthorization.Validate(root, host.RootElement, Observe(root.GetProperty("role").GetString()!), root.GetProperty("packageSha256").GetString()!, DateTimeOffset.UtcNow);
        if (decision.Missing.Length != 0) throw new InvalidDataException("Qualification data prerequisites became unavailable");
    }
    public static async Task InspectPolicyAsync(string executable, string configuration)
    {
        var info = new ProcessStartInfo(executable) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        info.ArgumentList.Add("--check-policy"); info.ArgumentList.Add(configuration);
        using var process = Process.Start(info) ?? throw new IOException("Read-only policy inspector unavailable");
        var output = process.StandardOutput.ReadToEndAsync(); var error = process.StandardError.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try { await process.WaitForExitAsync(timeout.Token); }
        catch { process.Kill(true); throw; }
        string text = await output; _ = await error;
        if (process.ExitCode != 0 || text.Length > 65536) throw new InvalidDataException("Read-only real policy signature/time/scope check refused; no data engine started");
    }
}
