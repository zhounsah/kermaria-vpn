using System.ServiceProcess;
using System.Security.Principal;
using System.Text.Json;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Runtime.Versioning;
using Kermaria.Configuration;

public static partial class EngineProvisionApi
{
    private sealed record PackageFile(string Path, byte[] Previous, byte[] Next);
    private sealed record PackageJournalLease(FileStream Stream, string Sha256) : IDisposable
    {
        public void Dispose() => Stream.Dispose();
    }

    [SupportedOSPlatform("windows")]
    private static void RequireLocalSystemForPackageMaintenance()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true)
            throw new InvalidOperationException("LocalSystem required for offline package maintenance.");
    }

    [SupportedOSPlatform("windows")]
    private static void RequireStoppedPackageServices()
    {
        using var management = new ServiceController("KermariaVpnServerManagement");
        using var engine = new ServiceController(ServiceName);
        if (management.Status != ServiceControllerStatus.Stopped || engine.Status != ServiceControllerStatus.Stopped)
            throw new InvalidOperationException("Both Kermaria server services must be stopped for offline package maintenance.");
    }

    private static string OfflinePackageRoot() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "Server");

    internal static async Task RefreshPackageOffline(string reason, Guid? installerOperation = null,
        bool restartPriorRunningEngine = false)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        RequireLocalSystemForPackageMaintenance();
        RequireStoppedPackageServices();
        var package = VerifyPayload();
        string root = OfflinePackageRoot();
        var pending = installerOperation.HasValue ? LoadRightsApplication(root) : null;
        bool carryRights = pending is { Pending: true, LocalCustody: true };
        if (carryRights)
            RequireMsiRightsMaintenance(installerOperation!.Value, restartPriorRunningEngine);
        EnsureNoPendingPolicyTransition(root, allowIndexedPolicyChange: carryRights);
        var owner = Owner(root);
        var carried = await PrepareMsiPendingRights(root, owner, pending, restartPriorRunningEngine);
        string operation = (installerOperation ?? Guid.NewGuid()).ToString("N");
        string reviewedReason = Reason(new Input(null, reason));
        Audit(root, operation, "prepared", "LocalSystem", reviewedReason);
        using var engine = new ServiceController(ServiceName);
        bool refreshed = await RefreshInstalledPackage(root, owner, package, engine, operation, "LocalSystem",
            reviewedReason, installerOperation.HasValue, carried);
        Console.WriteLine(JsonSerializer.Serialize(new { operationId = operation, packageRefreshed = refreshed }));
    }

    private static async Task<bool> RefreshInstalledPackage(string root, Owned owner, Payload package,
        ServiceController service, string operation, string actor, string reason, bool installerManaged = false,
        MsiPendingRights? carried = null)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();
        if (!Equal(owner.Command, Command(package.Host, HostConfig(root))))
            throw new Refusal("service_identity_changed");

        byte[] oldHost = Read(HostConfig(root), 16384, true);
        byte[] oldEngine = Read(EngineConfig(root), 65536, true);
        byte[] oldMarker = Read(Marker(root), 8192, true);
        if (!Equal(Hash(oldHost), owner.HostConfigSha256) || !Equal(Hash(oldEngine), owner.EngineConfigSha256) || Owner(root) != owner)
            throw new Refusal("owned_files_changed");

        var host = RepinHost(oldHost, package);
        byte[] nextEngine = RepinExistingBroker(oldEngine, package);
        PipeRepin? pipe = PrepareBrokerPipeRepin(root, oldEngine, oldHost, owner, package);
        using var oldBinding = JsonDocument.Parse(oldHost);
        if (Equal(oldBinding.RootElement.GetProperty("manifestSha256").GetString()!, package.ManifestHash) &&
            Equal(oldBinding.RootElement.GetProperty("engineSha256").GetString()!, package.EngineHash) &&
            nextEngine.AsSpan().SequenceEqual(oldEngine) && pipe is null)
            return false;
        if (carried is null && HasPendingIndexedPolicyChange(root)) throw new Refusal("indexed_policy_change_pending");
        host["engineConfigSha256"] = Hash(nextEngine);
        byte[] nextHost = JsonSerializer.SerializeToUtf8Bytes(host);

        var nextOwner = owner with
        {
            OperationId = operation,
            HostConfigSha256 = Hash(nextHost),
            EngineConfigSha256 = Hash(nextEngine),
            PipeConfigSha256 = pipe is null ? owner.PipeConfigSha256 : Hash(pipe.Next)
        };
        var files = new List<PackageFile>
        {
            new(EngineConfig(root), oldEngine, nextEngine),
            new(HostConfig(root), oldHost, nextHost),
            new(Marker(root), oldMarker, JsonSerializer.SerializeToUtf8Bytes(nextOwner))
        };
        if (pipe is not null)
            files.Insert(1, new(PipeConfig(root), pipe.Previous, pipe.Next));
        files.RemoveAll(file => file.Previous.AsSpan().SequenceEqual(file.Next));

        // The recovery view recognizes an unfinished intent even after a
        // process crash. These backups contain only provisioned configuration.
        string directory = Path.Combine(Dir(root), "transition-" + operation);
        StorageSecurity.EnsurePrivateDirectory(directory, machineOwned: true);
        // MSI replaces software and verifies the owned package binding. Policy,
        // certificates and journal contents belong to the engine activation path.
        using var journalLease = installerManaged && carried is null ? null :
            await ValidatePackageActivation(package, root, directory, service, oldEngine, nextEngine, carried);
        byte[] nextMarker = files.Single(file => file.Path == Marker(root)).Next;
        if (carried is not null)
            WriteMsiRightsBinding(root, directory, operation, package, carried, nextEngine, nextMarker);
        foreach (var file in files)
            Write(Path.Combine(directory, Path.GetFileNameWithoutExtension(file.Path) + ".previous.json"), file.Previous);

        service.Refresh();
        if (service.Status != ServiceControllerStatus.Stopped || Owner(root) != owner || VerifyPayload() != package)
            throw new Refusal("package_refresh_preconditions_changed");

        Write(Path.Combine(directory, "pending.json"), JsonSerializer.SerializeToUtf8Bytes(new
        {
            schema = "kermaria-engine-package-refresh-v1", operation, actor, reason, installerManaged,
            administrationJournalSha256 = journalLease?.Sha256,
            files = files.Select(file => new
            {
                name = Path.GetFileName(file.Path), oldSha256 = Hash(file.Previous), newSha256 = Hash(file.Next)
            }),
            replayJournalsMustNotBeRestored = true
        }));

        var replaced = new Stack<PackageFile>();
        try
        {
            foreach (var file in files)
            {
                ReplaceExact(file.Path, file.Previous, file.Next);
                replaced.Push(file);
            }
            if (Owner(root) != nextOwner)
                throw new Refusal("package_refresh_not_verified");
            Audit(root, operation, "package-refreshed", actor, reason);
            if (carried is null)
                Write(Path.Combine(directory, "resolved.json"), JsonSerializer.SerializeToUtf8Bytes(new { phase = "package-refreshed" }));
            return true;
        }
        catch (Exception failure) when (Known(failure))
        {
            try
            {
                while (replaced.TryPop(out var file))
                    ReplaceExact(file.Path, file.Next, file.Previous);
                if (Owner(root) != owner)
                    throw new Refusal("package_refresh_rollback_not_verified");
                Write(Path.Combine(directory, "resolved.json"), JsonSerializer.SerializeToUtf8Bytes(new { phase = "restored-before-start" }));
            }
            catch (Exception rollbackFailure) when (Known(rollbackFailure))
            {
                throw new Refusal("policy_transition_recovery_required");
            }
            throw;
        }
    }

    [SupportedOSPlatform("windows")]
    private static async Task<PackageJournalLease> ValidatePackageActivation(Payload package, string root, string directory,
        ServiceController service, byte[] oldEngine, byte[] nextEngine, MsiPendingRights? carried = null)
    {
        string candidate = Path.Combine(directory, "engine.candidate.json");
        Write(candidate, nextEngine);
        await CheckTransitionCandidate(package, candidate, root, null);
        if (carried is not null)
            await CheckEngineConfiguration(package, candidate,
                carried.AtTarget ? "--check-package-rebind-target" : "--check-package-rebind");
        service.Refresh();
        if (service.Status != ServiceControllerStatus.Stopped)
            throw new Refusal("package_refresh_preconditions_changed");
        // Hold the journal against concurrent changes until binding is complete.
        return await VerifyRefreshJournal(package, candidate, oldEngine, nextEngine);
    }

    internal static void RestoreMsiPackageOffline(Guid transaction)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        RequireLocalSystemForPackageMaintenance();
        string root = OfflinePackageRoot();
        string operation = transaction.ToString("N");
        string directory = Path.Combine(Dir(root), "transition-" + operation);
        string pending = Path.Combine(directory, "pending.json");
        if (!File.Exists(pending)) return;
        RequireStoppedPackageServices();
        if (File.Exists(Path.Combine(directory, MsiRightsBindingFile)) &&
            File.Exists(Path.Combine(directory, "resolved.json")))
        {
            using var completion = JsonDocument.Parse(Read(Path.Combine(directory, "resolved.json"), 8192, true));
            if (completion.RootElement.GetProperty("phase").GetString() == "package-refreshed")
                throw new Refusal("msi_pending_rights_already_committed");
        }

        var allowed = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [Path.GetFileName(EngineConfig(root))] = EngineConfig(root),
            [Path.GetFileName(PipeConfig(root))] = PipeConfig(root),
            [Path.GetFileName(HostConfig(root))] = HostConfig(root),
            [Path.GetFileName(Marker(root))] = Marker(root),
        };
        var changes = ReadMsiRestorePlan(Read(pending, 8192, true), operation, allowed,
            name => Read(Path.Combine(directory, Path.GetFileNameWithoutExtension(name) + ".previous.json"), 65536, true),
            path => Read(path, 65536, true));
        foreach (var change in changes.Reverse())
            ReplaceExact(change.Path, change.Previous, change.Next);

        _ = Owner(root);
        byte[] result = JsonSerializer.SerializeToUtf8Bytes(new { phase = "msi-rolled-back" });
        string resolved = Path.Combine(directory, "resolved.json");
        if (!File.Exists(resolved)) Write(resolved, result);
        string outcome = Path.Combine(directory, "msi-rollback.json");
        if (!File.Exists(Path.Combine(root, "engine-provision-" + operation + "-msi-rolled-back.json")))
            Audit(root, operation, "msi-rolled-back", "LocalSystem", "Server MSI rollback");
        if (!File.Exists(outcome)) Write(outcome, result);
    }

    private static IReadOnlyList<PackageFile> ReadMsiRestorePlan(byte[] pending, string operation,
        IReadOnlyDictionary<string, string> allowed, Func<string, byte[]> readBackup, Func<string, byte[]> readCurrent)
    {
        using var journal = JsonDocument.Parse(pending);
        var record = journal.RootElement;
        ConfigurationStore.Unique(record);
        if (record.GetProperty("schema").GetString() != "kermaria-engine-package-refresh-v1" ||
            record.GetProperty("operation").GetString() != operation ||
            !record.GetProperty("installerManaged").GetBoolean() ||
            !record.GetProperty("replayJournalsMustNotBeRestored").GetBoolean())
            throw new Refusal("msi_package_rollback_record_invalid");

        var files = record.GetProperty("files");
        if (files.GetArrayLength() is < 1 or > 4) throw new Refusal("msi_package_rollback_record_invalid");
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var plan = new List<PackageFile>();
        foreach (var item in files.EnumerateArray())
        {
            ConfigurationStore.Unique(item);
            string name = item.GetProperty("name").GetString() ?? "";
            if (!seen.Add(name) || !allowed.TryGetValue(name, out var path))
                throw new Refusal("msi_package_rollback_record_invalid");
            string oldHash = item.GetProperty("oldSha256").GetString() ?? "";
            string newHash = item.GetProperty("newSha256").GetString() ?? "";
            if (oldHash.Length != 64 || newHash.Length != 64 || !oldHash.All(Uri.IsHexDigit) || !newHash.All(Uri.IsHexDigit))
                throw new Refusal("msi_package_rollback_record_invalid");
            byte[] backup = readBackup(name);
            byte[] current = readCurrent(path);
            if (!Equal(Hash(backup), oldHash)) throw new Refusal("msi_package_rollback_backup_changed");
            string currentHash = Hash(current);
            if (Equal(currentHash, oldHash)) continue;
            if (!Equal(currentHash, newHash)) throw new Refusal("msi_package_rollback_current_changed");
            plan.Add(new(path, current, backup));
        }
        return plan;
    }

    private static bool ValidJournalCheck(string response, string organization, string hash)
    {
        try
        {
            using var doc = JsonDocument.Parse(response);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return false;
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in root.EnumerateObject())
                if (!names.Add(property.Name)) return false;
            if (names.Count != 6 || !names.SetEquals(["schema", "organization", "journalSha256", "recordCount", "admissionRevision", "admission"])) return false;
            if (!root.GetProperty("recordCount").TryGetUInt64(out ulong count) || count > 10_000 ||
                !root.GetProperty("admissionRevision").TryGetUInt64(out ulong revision) || revision > count)
                return false;
            return root.GetProperty("schema").GetString() == "kermaria-engine-control-journal-check-v1" &&
                root.GetProperty("organization").GetString() == organization &&
                root.GetProperty("journalSha256").GetString() == hash &&
                hash.Length == 64 && hash.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f') &&
                root.GetProperty("admission").GetString() == (revision % 2 == 0 ? "open" : "draining");
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException) { return false; }
    }

    private static async Task<PackageJournalLease> VerifyRefreshJournal(Payload package, string candidate, byte[] oldEngine, byte[] nextEngine)
    {
        FileStream? journal = null;
        try
        {
            using var oldDoc = JsonDocument.Parse(oldEngine);
            using var nextDoc = JsonDocument.Parse(nextEngine);
            ConfigurationStore.Unique(oldDoc.RootElement);
            ConfigurationStore.Unique(nextDoc.RootElement);
            string? org = oldDoc.RootElement.GetProperty("policy_organization").GetString();
            string? nextOrg = nextDoc.RootElement.GetProperty("policy_organization").GetString();
            string? path = oldDoc.RootElement.GetProperty("administration").GetProperty("journal_file").GetString();
            string? nextPath = nextDoc.RootElement.GetProperty("administration").GetProperty("journal_file").GetString();
            if (string.IsNullOrWhiteSpace(org) || org != nextOrg || path != nextPath || !Local(path))
                throw new Refusal("package_refresh_journal_preflight_failed");
            StorageSecurity.Verify(path!, true);
            journal = new FileStream(path!, FileMode.Open, FileAccess.Read, FileShare.Read);
            StorageSecurity.Verify(path!, true);
            if (journal.Length > 16 * 1024 * 1024)
                throw new Refusal("package_refresh_journal_preflight_failed");
            string hash = Convert.ToHexString(SHA256.HashData(journal)).ToLowerInvariant();

            // Hold the verified executable and candidate configuration against writes and deletion.
            StorageSecurity.Verify(package.Engine, false);
            using var executable = new FileStream(package.Engine, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!Equal(Convert.ToHexString(SHA256.HashData(executable)), package.EngineHash) || VerifyPayload() != package)
                throw new Refusal("package_refresh_preconditions_changed");
            StorageSecurity.Verify(candidate, true);
            using var config = new FileStream(candidate, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!Equal(Convert.ToHexString(SHA256.HashData(config)), Hash(nextEngine)))
                throw new Refusal("package_refresh_preconditions_changed");
            var start = new ProcessStartInfo(package.Engine) { UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = Path.GetDirectoryName(candidate)! };
            foreach (string key in start.Environment.Keys.Where(k => k.StartsWith("KVPN_", StringComparison.OrdinalIgnoreCase)).ToArray()) start.Environment.Remove(key);
            start.ArgumentList.Add("--verify-administration-journal");
            start.ArgumentList.Add(candidate);
            using var child = Process.Start(start) ?? throw new Refusal("package_refresh_journal_preflight_failed");
            static async Task<byte[]?> Drain(Stream stream, int limit)
            {
                using var result = new MemoryStream();
                byte[] buffer = new byte[4096]; int read; bool overflow = false;
                while ((read = await stream.ReadAsync(buffer)) != 0)
                    if (!overflow && result.Length + read <= limit) result.Write(buffer, 0, read); else overflow = true;
                return overflow ? null : result.ToArray();
            }
            var stdout = Drain(child.StandardOutput.BaseStream, 8192);
            var stderr = Drain(child.StandardError.BaseStream, 8192);
            try
            {
                await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(20));
                await Task.WhenAll(stdout, stderr).WaitAsync(TimeSpan.FromSeconds(2));
            }
            catch { try { child.Kill(true); } catch { } throw new Refusal("package_refresh_journal_preflight_failed"); }
            byte[]? output = await stdout;
            if (child.ExitCode != 0 || output is null || await stderr is null || !ValidJournalCheck(new System.Text.UTF8Encoding(false, true).GetString(output), org, hash))
                throw new Refusal("package_refresh_journal_preflight_failed");
            var result = new PackageJournalLease(journal, hash);
            journal = null;
            return result;
        }
        catch (Exception e) when (Known(e) || e is System.Text.DecoderFallbackException)
        {
            if (e is Refusal && e.Message == "package_refresh_preconditions_changed") throw;
            throw new Refusal("package_refresh_journal_preflight_failed");
        }
        finally { journal?.Dispose(); }
    }
}
