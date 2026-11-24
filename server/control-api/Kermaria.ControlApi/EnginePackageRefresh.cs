using System.ServiceProcess;
using System.Security.Principal;
using System.Text.Json;
using Kermaria.Configuration;

public static partial class EngineProvisionApi
{
    private sealed record PackageFile(string Path, byte[] Previous, byte[] Next);

    internal static async Task RefreshPackageOffline(string reason)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();
        using var identity = WindowsIdentity.GetCurrent();
        if (identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true)
            throw new InvalidOperationException("LocalSystem required for offline package maintenance.");

        using var management = new ServiceController("KermariaVpnServerManagement");
        using var engine = new ServiceController(ServiceName);
        if (management.Status != ServiceControllerStatus.Stopped || engine.Status != ServiceControllerStatus.Stopped)
            throw new InvalidOperationException("Both Kermaria server services must be stopped for offline package maintenance.");
        var package = VerifyPayload();
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "Server");
        EnsureNoPendingPolicyTransition(root);
        var owner = Owner(root);
        string operation = Guid.NewGuid().ToString("N");
        string reviewedReason = Reason(new Input(null, reason));
        Audit(root, operation, "prepared", "LocalSystem", reviewedReason);
        bool refreshed = await RefreshInstalledPackage(root, owner, package, engine, operation, "LocalSystem", reviewedReason);
        Console.WriteLine(JsonSerializer.Serialize(new { operationId = operation, packageRefreshed = refreshed }));
    }

    private static async Task<bool> RefreshInstalledPackage(string root, Owned owner, Payload package,
        ServiceController service, string operation, string actor, string reason)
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
        string candidate = Path.Combine(directory, "engine.candidate.json");
        Write(candidate, nextEngine);
        await CheckTransitionCandidate(package, candidate, root, null);
        foreach (var file in files)
            Write(Path.Combine(directory, Path.GetFileNameWithoutExtension(file.Path) + ".previous.json"), file.Previous);

        service.Refresh();
        if (service.Status != ServiceControllerStatus.Stopped || Owner(root) != owner || VerifyPayload() != package)
            throw new Refusal("package_refresh_preconditions_changed");

        Write(Path.Combine(directory, "pending.json"), JsonSerializer.SerializeToUtf8Bytes(new
        {
            schema = "kermaria-engine-package-refresh-v1", operation, actor, reason,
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
}
