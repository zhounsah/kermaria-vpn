using System.Net;
using System.Runtime.Versioning;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Configuration;

public static partial class EngineProvisionApi
{
    internal static string? RuntimeObservationTokenFile(string root, string organization, int port, string controlTokenFile)
    {
        if (!OperatingSystem.IsWindows() || !File.Exists(Marker(root))) return null;
        try
        {
            var owner = Owner(root);
            byte[] configured = Read(EngineConfig(root), 65536, true);
            if (!Equal(Hash(configured), owner.EngineConfigSha256)) return null;
            using var document = JsonDocument.Parse(configured);
            var config = document.RootElement;
            ConfigurationStore.Unique(config);
            var administration = config.GetProperty("administration");
            string readTokenFile = administration.GetProperty("read_token_file").GetString() ?? "";
            string installedControlTokenFile = administration.GetProperty("control_token_file").GetString() ?? "";
            return config.GetProperty("policy_organization").GetString() == organization &&
                administration.GetProperty("port").GetInt32() == port &&
                Equal(installedControlTokenFile, controlTokenFile) && Local(readTokenFile) &&
                !Equal(readTokenFile, controlTokenFile) ? readTokenFile : null;
        }
        catch (Exception error) when (Known(error)) { return null; }
    }

    private sealed record OwnedEngineConfiguration(Owned Ownership, byte[] Engine, byte[] Host, byte[] Marker);
    private sealed record ObservedEngineConfigurationChange(string Kind, string Operation, OwnedEngineConfiguration Previous,
        Payload Package, EngineObservationScope Before, EngineObservationScope After, byte[] Candidate,
        string PreviousCertificate, string NextCertificate, object Detail, bool AllowExpiredListeners = false);
    private sealed record ObservedConfigurationOutcome(string Status, string? Reason = null, bool VpnAccessSuspended = false);

    private static OwnedEngineConfiguration ReadOwnedEngineConfiguration(string root)
    {
        var owner = Owner(root);
        byte[] engine = Read(EngineConfig(root), 65536, true);
        byte[] host = Read(HostConfig(root), 16384, true);
        byte[] marker = Read(Marker(root), 8192, true);
        if (!Equal(Hash(engine), owner.EngineConfigSha256) || !Equal(Hash(host), owner.HostConfigSha256) ||
            JsonSerializer.Deserialize<Owned>(marker) != owner)
            throw new Refusal("owned_files_changed");
        return new(owner, engine, host, marker);
    }

    [SupportedOSPlatform("windows")]
    private static async Task<ObservedConfigurationOutcome> ApplyObservedEngineConfiguration(string root, ConfigurationStore store,
        ObservedEngineConfigurationChange change, string administrator, string reason, CancellationToken stop)
    {
        var previous = change.Previous;
        var host = JsonNode.Parse(previous.Host)!.AsObject();
        host["engineConfigSha256"] = Hash(change.Candidate);
        byte[] nextHost = JsonSerializer.SerializeToUtf8Bytes(host);
        var nextOwner = previous.Ownership with { OperationId = change.Operation,
            EngineConfigSha256 = Hash(change.Candidate), HostConfigSha256 = Hash(nextHost) };
        PackageFile[] files =
        [
            new(EngineConfig(root), previous.Engine, change.Candidate),
            new(HostConfig(root), previous.Host, nextHost),
            new(Marker(root), previous.Marker, JsonSerializer.SerializeToUtf8Bytes(nextOwner))
        ];
        string directory = Path.Combine(Dir(root), "transition-" + change.Operation);
        StorageSecurity.EnsurePrivateDirectory(directory, machineOwned: true);
        string candidate = Path.Combine(directory, "engine.candidate.json");
        Write(candidate, change.Candidate);
        await CheckTransitionCandidate(change.Package, candidate, root, null, change.AllowExpiredListeners);
        foreach (var file in files)
            Write(Path.Combine(directory, Path.GetFileNameWithoutExtension(file.Path) + ".previous.json"), file.Previous);

        RequireEngineRestartAvailable(root, store);
        using var service = new ServiceController(ServiceName);
        if (service.Status != ServiceControllerStatus.Running)
            throw new Refusal("service_not_running");
        if (Owner(root) != previous.Ownership || ReadRestartPackage(root, previous.Ownership) != change.Package)
            throw new Refusal("engine_configuration_scope_changed");
        var baseline = await ObserveRestartPolicy(change.Before, stop);
        IPEndPoint[]? expiredBindings = null;
        if (baseline is null && change.AllowExpiredListeners)
        {
            var expired = await CommercialSessionsApi.ReadExpiredStatus(change.Before.Organization, change.Before.Port,
                change.Before.ReadTokenFile, stop);
            expiredBindings = ExpiredListenerBindings(expired, change.Before);
            if (expired is not null && expiredBindings is not null)
                baseline = (expired.PolicyRevision, expired.PolicySha256);
        }
        if (baseline is null || (expiredBindings is null && !Equal(change.PreviousCertificate,
            await CommercialSessionsApi.ReadBoundServerCertificate(change.Before.Organization,
                change.Before.Port, change.Before.ReadTokenFile, stop) ?? "")))
            throw new Refusal("configuration_change_requires_observed_engine");
        var previousBindings = expiredBindings ?? change.Before.Listeners;

        stop.ThrowIfCancellationRequested();
        Audit(root, change.Operation, change.Kind + "-prepared", administrator, reason);
        WriteAuditRecord(Path.Combine(directory, "pending.json"), new
        {
            schema = "kermaria-observed-engine-configuration-v1", change.Operation, change.Kind, administrator, reason,
            change.Before.Organization, change.Detail, policyRevision = baseline.Value.Revision, policySha256 = baseline.Value.Sha256,
            files = files.Select(file => new { name = Path.GetFileName(file.Path), oldSha256 = Hash(file.Previous), newSha256 = Hash(file.Next) }),
            replayJournalsMustNotBeRestored = true
        });

        bool candidateStartRequested = false, verified = false;
        try
        {
            service.Stop(stopDependentServices: false);
            await Wait(service, ServiceControllerStatus.Stopped);
            RequireEngineRestartAvailable(root, store, directory);
            if (Owner(root) != previous.Ownership || ReadRestartPackage(root, previous.Ownership) != change.Package)
                throw new Refusal("engine_configuration_scope_changed");
            foreach (var file in files) ReplaceExact(file.Path, file.Previous, file.Next);
            if (Owner(root) != nextOwner) throw new Refusal("owned_files_changed");

            WriteAuditRecord(Path.Combine(directory, "start-attempted.json"), new { at = DateTimeOffset.UtcNow });
            candidateStartRequested = true;
            service.Start();
            await Wait(service, ServiceControllerStatus.Running);
            var required = change.AllowExpiredListeners
                ? previousBindings.Concat(change.After.Listeners.Except(change.Before.Listeners)).ToArray() : null;
            bool? accessSuspended = await WaitForObservedConfiguration(change.After, baseline.Value, change.NextCertificate,
                required, expiredBindings is not null);
            if (accessSuspended is null ||
                Owner(root) != nextOwner || ReadRestartPackage(root, nextOwner) != change.Package)
                throw new Refusal("configuration_change_not_observed");
            verified = true;
            Audit(root, change.Operation, change.Kind + "-applied", administrator, reason);
            WriteAuditRecord(Path.Combine(directory, "resolved.json"), new { phase = "configuration-applied", at = DateTimeOffset.UtcNow });
            return new("applied", VpnAccessSuspended: accessSuspended.Value);
        }
        catch (Exception failure) when (Known(failure))
        {
            string diagnostic = failure is Refusal ? failure.Message : "configuration_change_failed";
            if (!verified)
            {
                try
                {
                    await RestoreObservedEngineConfiguration(root, store, directory, service, change, nextOwner,
                        files, candidateStartRequested, baseline.Value, expiredBindings);
                    Audit(root, change.Operation, change.Kind + "-restored", administrator, reason);
                    WriteAuditRecord(Path.Combine(directory, "resolved.json"), new { phase = "configuration-restored", diagnostic, at = DateTimeOffset.UtcNow });
                    return new("restored", diagnostic);
                }
                catch (Exception restoreFailure) when (Known(restoreFailure)) { }
            }
            try { Audit(root, change.Operation, change.Kind + "-manual-review", administrator, reason); }
            catch (Exception auditFailure) when (Known(auditFailure)) { }
            return new("manual_review", diagnostic);
        }
    }

    [SupportedOSPlatform("windows")]
    private static async Task RestoreObservedEngineConfiguration(string root, ConfigurationStore store, string directory,
        ServiceController service, ObservedEngineConfigurationChange change, Owned nextOwner, PackageFile[] files,
        bool candidateStartRequested, (string Revision, string Sha256) baseline, IPEndPoint[]? expiredBindings)
    {
        RequireEngineRestartAvailable(root, store, directory);
        if (VerifyPayload() != change.Package) throw new Refusal("engine_configuration_scope_changed");
        AssertService(change.Previous.Ownership.Command);
        service.Refresh();
        if (candidateStartRequested && service.Status == ServiceControllerStatus.Running)
        {
            if (Owner(root) != nextOwner) throw new Refusal("owned_files_changed");
            service.Stop(stopDependentServices: false);
            await Wait(service, ServiceControllerStatus.Stopped);
        }
        else if (service.Status == ServiceControllerStatus.StopPending)
            await Wait(service, ServiceControllerStatus.Stopped);

        service.Refresh();
        // Only restore the installed configuration. Its signed policy inputs
        // and live replay journals are the same for both configurations.
        if (service.Status == ServiceControllerStatus.Stopped)
        {
            foreach (var file in files.Reverse())
            {
                byte[] current = Read(file.Path, 65536, true);
                if (current.AsSpan().SequenceEqual(file.Previous)) continue;
                if (!current.AsSpan().SequenceEqual(file.Next)) throw new Refusal("live_configuration_changed");
                ReplaceExact(file.Path, file.Next, file.Previous);
            }
            if (Owner(root) != change.Previous.Ownership) throw new Refusal("owned_files_changed");
            await CheckTransitionCandidate(change.Package, EngineConfig(root), root, null, change.AllowExpiredListeners);
            service.Start();
            await Wait(service, ServiceControllerStatus.Running);
        }
        else if (service.Status != ServiceControllerStatus.Running || candidateStartRequested)
            throw new Refusal("previous_service_state_unverifiable");

        var required = change.AllowExpiredListeners ? expiredBindings ?? change.Before.Listeners : null;
        if (Owner(root) != change.Previous.Ownership ||
            await WaitForObservedConfiguration(change.Before, baseline, change.PreviousCertificate, required, expiredBindings is not null) is null)
            throw new Refusal("previous_configuration_not_observed");
    }

    // The listener operation can confirm TCP binding while the exact signed
    // predecessor is expired. Only the active observation can confirm TLS.
    private static async Task<bool?> WaitForObservedConfiguration(EngineObservationScope scope,
        (string Revision, string Sha256) expected, string certificate,
        IPEndPoint[]? requiredExpiredBindings, bool requireExpired)
    {
        if (requiredExpiredBindings is null)
            return await WaitForObservedEngine(scope, expected, certificate) ? false : null;
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        try
        {
            while (!deadline.IsCancellationRequested)
            {
                var expired = await CommercialSessionsApi.ReadExpiredStatus(scope.Organization, scope.Port,
                    scope.ReadTokenFile, deadline.Token);
                if (expired is not null && (expired.PolicyRevision, expired.PolicySha256) == expected &&
                    ExpiredListenerBindings(expired, scope) is { } bound && requiredExpiredBindings.All(bound.Contains))
                    return true;
                if (!requireExpired && await ObserveRestartPolicy(scope, deadline.Token) == expected &&
                    Equal(certificate, await CommercialSessionsApi.ReadBoundServerCertificate(scope.Organization, scope.Port,
                        scope.ReadTokenFile, deadline.Token) ?? ""))
                    return false;
                await Task.Delay(250, deadline.Token);
            }
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested) { }
        return null;
    }
}
