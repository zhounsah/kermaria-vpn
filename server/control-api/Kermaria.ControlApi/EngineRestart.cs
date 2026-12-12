using System.Runtime.Versioning;
using System.ServiceProcess;
using System.Text.Json;
using Kermaria.Configuration;

public static partial class EngineProvisionApi
{
    private static void MapEngineRestart(WebApplication app, ConfigurationStore store, string root, Func<string> actor)
    {
        app.MapPost("/api/v1/engine-setup/provision/restart", async (HttpContext context) =>
        {
            if (!await Gate.WaitAsync(0)) return Results.Conflict(new { ok = false, reason = "operation_in_progress" });
            try
            {
                var input = await InputFrom(context);
                if (input.OrganizationId is not { } organization || !ProductConfiguration.Id(organization) ||
                    input.EngineConfigPath is not null || input.StartImmediately || input.AcceptAutomaticRenewalRestart || input.RecoverAfterExpiry)
                    return Results.BadRequest(new { ok = false, reason = "invalid_engine_restart_scope" });
                string reason = Reason(input), administrator = actor();
                _ = SessionBinding(context, administrator);
                if (!OperatingSystem.IsWindows()) throw new Refusal("windows_required");
                return await RestartEngine(store, root, organization, administrator, reason, context.RequestAborted);
            }
            catch (Exception failure) when (Known(failure))
            {
                return Results.Conflict(new { ok = false, reason = failure is Refusal ? failure.Message : "engine_restart_precheck_failed" });
            }
            finally { Gate.Release(); }
        });
    }

    [SupportedOSPlatform("windows")]
    private static async Task<IResult> RestartEngine(ConfigurationStore store, string root, string organization,
        string administrator, string reason, CancellationToken requestAborted)
    {
        RequireEngineRestartAvailable(root, store);
        var owner = Owner(root);
        var scope = ReadEngineObservationScope(root);
        if (scope.Organization != organization) throw new Refusal("invalid_engine_restart_scope");
        using var service = new ServiceController(ServiceName);
        if (service.Status != ServiceControllerStatus.Running) throw new Refusal("service_not_running");
        var baseline = await ObserveRestartPolicy(scope, requestAborted);
        if (baseline is null) throw new Refusal("engine_restart_observation_unavailable");
        var package = ReadRestartPackage(root, owner);
        RequireEngineRestartAvailable(root, store);
        if (Owner(root) != owner) throw new Refusal("owned_files_changed");
        service.Refresh();
        if (service.Status != ServiceControllerStatus.Running) throw new Refusal("service_not_running");

        string operation = Guid.NewGuid().ToString("N");
        requestAborted.ThrowIfCancellationRequested();
        Audit(root, operation, "restart-requested", administrator, reason);
        // Complete the service transition even if the browser disconnects after the stop request.
        try
        {
            service.Stop(stopDependentServices: false);
            await Wait(service, ServiceControllerStatus.Stopped);
            RequireEngineRestartAvailable(root, store);
            if (Owner(root) != owner || ReadRestartPackage(root, owner) != package)
                throw new Refusal("engine_restart_configuration_changed");
            service.Start();
            await Wait(service, ServiceControllerStatus.Running);

            if (!await WaitForObservedEngine(scope, baseline))
                throw new Refusal("engine_restart_observation_unavailable");
            if (Owner(root) != owner || ReadRestartPackage(root, owner) != package)
                throw new Refusal("engine_restart_configuration_changed");
            service.Refresh();
            if (service.Status != ServiceControllerStatus.Running) throw new Refusal("service_not_running");
            Audit(root, operation, "restart-verified", administrator, reason);
            return Results.Json(new { ok = true, operationId = operation, restarted = true,
                serviceState = "Running", configurationPreserved = true, engineVerified = true });
        }
        catch (Exception failure) when (Known(failure))
        {
            string state = "Unverifiable";
            bool configurationPreserved = false;
            string diagnostic = failure is Refusal ? failure.Message :
                failure is OperationCanceledException ? "engine_restart_observation_unavailable" : "service_operation_failed";
            try
            {
                if (Owner(root) == owner)
                {
                    service.Refresh();
                    state = service.Status.ToString();
                    configurationPreserved = ReadRestartPackage(root, owner) == package;
                }
            }
            catch (Exception checkFailure) when (Known(checkFailure)) { }
            try
            {
                WriteAuditRecord(Path.Combine(root, $"engine-provision-{operation}-restart-unconfirmed.json"),
                    new { operationId = operation, phase = "restart-unconfirmed", actor = administrator, reason,
                        diagnostic, serviceState = state, configurationPreserved, at = DateTimeOffset.UtcNow });
            }
            catch (Exception auditFailure) when (Known(auditFailure)) { }
            return Results.Json(new { ok = true, operationId = operation, restarted = false, serviceState = state,
                configurationPreserved, engineVerified = false, reason = diagnostic });
        }
    }

    private static void RequireEngineRestartAvailable(string root, ConfigurationStore store, string? exceptTransition = null)
    {
        if (!HasStandaloneRenewalAuthority(root, store)) throw new Refusal("engine_restart_requires_standalone");
        EnsureNoPendingPolicyTransition(root, exceptTransition: exceptTransition);
        if (LoadRightsApplication(root) is { Pending: true }) throw new Refusal("confirmed_rights_application_pending");
    }

    private static Payload ReadRestartPackage(string root, Owned owner)
    {
        var package = VerifyPayload();
        byte[] host = Read(HostConfig(root), 16384, true);
        byte[] engine = Read(EngineConfig(root), 65536, true);
        using var configuration = JsonDocument.Parse(host);
        var binding = configuration.RootElement;
        if (!Equal(owner.Command, Command(package.Host, HostConfig(root))) ||
            !Equal(Hash(host), owner.HostConfigSha256) || !Equal(Hash(engine), owner.EngineConfigSha256) ||
            !Equal(binding.GetProperty("enginePath").GetString()!, package.Engine) ||
            !Equal(binding.GetProperty("engineSha256").GetString()!, package.EngineHash) ||
            !Equal(binding.GetProperty("manifestPath").GetString()!, package.Manifest) ||
            !Equal(binding.GetProperty("manifestSha256").GetString()!, package.ManifestHash) ||
            !Equal(binding.GetProperty("signerSha256").GetString()!, package.Signer) ||
            !RepinExistingBroker(engine, package).AsSpan().SequenceEqual(engine) ||
            PrepareBrokerPipeRepin(root, engine, host, owner, package) is not null)
            throw new Refusal("engine_restart_package_changed");
        return package;
    }

    private static async Task<(string Revision, string Sha256)?> ObserveRestartPolicy(EngineObservationScope scope,
        CancellationToken cancellation)
    {
        var policy = await CommercialSessionsApi.ReadBoundLocalPolicy(scope.Organization, scope.Port, scope.ControlTokenFile, cancellation);
        if (policy is null ||
            !await CommercialSessionsApi.ObserveBoundTlsListeners(scope.Organization, scope.Port, scope.ReadTokenFile, scope.Listeners, scope.WssPorts, cancellation))
            return null;
        var loaded = await CommercialSessionsApi.ReadBoundLocalPolicy(scope.Organization, scope.Port, scope.ControlTokenFile, cancellation);
        return loaded?.PolicyRevision == policy.PolicyRevision && loaded.PolicySha256 == policy.PolicySha256
            ? (policy.PolicyRevision, policy.PolicySha256) : null;
    }

    private static async Task<bool> WaitForObservedEngine(EngineObservationScope scope,
        (string Revision, string Sha256)? expected = null, string? expectedCertificate = null)
    {
        using var observation = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        try
        {
            while (!observation.IsCancellationRequested)
            {
                if (await ObserveRestartPolicy(scope, observation.Token) is { } loaded &&
                    (expected is null || loaded == expected.Value) &&
                    (expectedCertificate is null || Equal(expectedCertificate,
                        await CommercialSessionsApi.ReadBoundServerCertificate(scope.Organization, scope.Port, scope.ReadTokenFile, observation.Token) ?? "")))
                    return true;
                await Task.Delay(250, observation.Token);
            }
        }
        catch (OperationCanceledException) when (observation.IsCancellationRequested) { }
        return false;
    }
}
