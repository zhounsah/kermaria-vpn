using System.Runtime.Versioning;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;
using Kermaria.Windows;

public static partial class EngineProvisionApi
{
    private const string ManagementServiceName = "KermariaVpnServerManagement";
    private const string StartupSchema = "kermaria-engine-automatic-start-v1";
    private sealed record StartupChange(string OrganizationId, bool Enabled);
    private sealed record StartupSetting(string Schema, string OrganizationId, string Actor, bool Enabled,
        Guid LastBoot, string Outcome, DateTimeOffset ChangedAt)
    {
        [JsonIgnore]
        public bool Valid => Schema == StartupSchema && ProductConfiguration.Id(OrganizationId) &&
            ProductConfiguration.Id(Actor) && LastBoot != Guid.Empty && ChangedAt != default &&
            (Enabled ? Outcome is "scheduled" or "starting" or "verified" or "already_running" or "stopped_manually" or "error" :
                Outcome == "disabled");

        public bool NeedsAttempt(Guid boot) => Enabled && Valid && boot != Guid.Empty && boot != LastBoot;
    }

    private static string StartupPath(string root) => Path.Combine(root, "engine-automatic-start.json");

    private static StartupSetting? LoadStartupSetting(string root)
    {
        string path = StartupPath(root);
        if (!File.Exists(path)) return null;
        VerifyAutomaticRenewalMachineStorage(root, path);
        var setting = JsonSerializer.Deserialize<StartupSetting>(Read(path, 8192, true), CommercialCheckpointClient.Json);
        return setting is { Valid: true } ? setting : throw new InvalidDataException("Invalid engine startup setting.");
    }

    private static void SaveStartupSetting(string root, StartupSetting setting)
    {
        if (!setting.Valid) throw new InvalidDataException("Invalid engine startup setting.");
        SaveProtectedPolicyState(root, StartupPath(root), JsonSerializer.SerializeToUtf8Bytes(setting, CommercialCheckpointClient.Json));
    }

    [SupportedOSPlatform("windows")]
    private static bool ManagementStartsWithWindows()
    {
        using var service = new ServiceController(ManagementServiceName);
        return service.StartType == ServiceStartMode.Automatic;
    }

    private static void MapEngineAutomaticStartup(WebApplication app, ConfigurationStore store, string root, Func<string> actor)
    {
        const string route = "/api/v1/engine-setup/provision/automatic-start";
        app.MapGet(route, (string organization) =>
        {
            if (!ProductConfiguration.Id(organization)) return Results.BadRequest(new { error = "invalid_engine_startup_scope" });
            if (!OperatingSystem.IsWindows()) return Results.Ok(new { state = "unavailable" });
            StartupSetting? setting = null;
            try
            {
                setting = LoadStartupSetting(root);
                bool available = app.Services.GetService<EngineStartupService>() is not null && ManagementStartsWithWindows() &&
                    HasStandaloneRenewalAuthority(root, store);
                if (setting is not { Enabled: true } || setting.OrganizationId != organization)
                    return Results.Ok(new { state = available ? "disabled" : "unavailable", enabled = false, available });
                if (!available || setting.Actor != actor())
                    return Results.Ok(new { state = "unavailable", enabled = true, available = false });
                string state = setting.NeedsAttempt(WindowsBootIdentity.Current()) ? "pending" : setting.Outcome;
                return Results.Ok(new { state, enabled = true, available, at = setting.ChangedAt });
            }
            catch (Exception failure) when (Known(failure))
            {
                return Results.Ok(new { state = "unavailable", enabled = setting is { Enabled: true } && setting.OrganizationId == organization,
                    available = false });
            }
        });

        app.MapPut(route, async (HttpContext context) =>
        {
            if (!await Gate.WaitAsync(0, context.RequestAborted))
                return Results.Conflict(new { error = "operation_in_progress" });
            try
            {
                var request = await TransitionBody<StartupChange>(context);
                string administrator = actor();
                _ = SessionBinding(context, administrator);
                string reason = CommercialAuditReason.Read(context);
                if (!ProductConfiguration.Id(request.OrganizationId) ||
                    !store.Read().Organizations.Any(org => org.Id == request.OrganizationId))
                    return Results.BadRequest(new { error = "invalid_engine_startup_scope" });
                if (!OperatingSystem.IsWindows()) throw new Refusal("windows_required");

                var previous = LoadStartupSetting(root);
                string operation = Guid.NewGuid().ToString("N");
                if (!request.Enabled)
                {
                    if (previous is { Enabled: true } && previous.OrganizationId == request.OrganizationId)
                    {
                        Audit(root, operation, "startup-disable-requested", administrator, reason);
                        SaveStartupSetting(root, previous with { Enabled = false, Outcome = "disabled", ChangedAt = DateTimeOffset.UtcNow });
                        Audit(root, operation, "startup-disabled", administrator, reason);
                    }
                    return Results.Ok(new { state = "disabled", enabled = false });
                }

                if (app.Services.GetService<EngineStartupService>() is null || !ManagementStartsWithWindows())
                    throw new Refusal("automatic_management_start_required");
                RequireEngineRestartAvailable(root, store);
                var owner = Owner(root);
                var scope = ReadEngineObservationScope(root);
                if (scope.Organization != request.OrganizationId) throw new Refusal("invalid_engine_startup_scope");
                using var engine = new ServiceController(ServiceName);
                if (engine.Status != ServiceControllerStatus.Running ||
                    await ObserveRestartPolicy(scope, context.RequestAborted) is null)
                    throw new Refusal("engine_startup_observation_unavailable");
                _ = ReadRestartPackage(root, owner);
                if (Owner(root) != owner) throw new Refusal("owned_files_changed");
                engine.Refresh();
                if (engine.Status != ServiceControllerStatus.Running) throw new Refusal("service_not_running");
                Guid boot = WindowsBootIdentity.Current();
                context.RequestAborted.ThrowIfCancellationRequested();
                Audit(root, operation, "startup-enable-requested", administrator, reason);
                SaveStartupSetting(root, new StartupSetting(StartupSchema, request.OrganizationId, administrator, true,
                    boot, "scheduled", DateTimeOffset.UtcNow));
                Audit(root, operation, "startup-enabled", administrator, reason);
                return Results.Ok(new { state = "scheduled", enabled = true });
            }
            catch (Exception failure) when (Known(failure))
            {
                return Results.Conflict(new { error = failure is Refusal ? failure.Message : "engine_startup_configuration_refused" });
            }
            finally { Gate.Release(); }
        });
    }

    internal sealed class EngineStartupService(string root, ConfigurationStore store, Func<string?> administrator,
        IHostApplicationLifetime lifetime, ILogger<EngineStartupService> logger) : BackgroundService
    {
        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            if (!OperatingSystem.IsWindows()) return;
            var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var startup = lifetime.ApplicationStarted.Register(() => started.TrySetResult());
            await started.Task.WaitAsync(stoppingToken);
            try
            {
                var setting = LoadStartupSetting(root);
                if (setting is not { Enabled: true } || setting.Actor != administrator() ||
                    !ManagementStartsWithWindows() || !HasStandaloneRenewalAuthority(root, store))
                    return;
                Guid boot = await ObserveNewBoot(setting, stoppingToken);
                if (boot == Guid.Empty) return;
                await Gate.WaitAsync(stoppingToken);
                try
                {
                    if (LoadStartupSetting(root) is not { } current || current.Actor != administrator() ||
                        !current.NeedsAttempt(boot) || WindowsBootIdentity.Current() != boot || !ManagementStartsWithWindows())
                        return;
                    await StartAtWindowsBoot(root, store,
                        current with { LastBoot = boot, Outcome = "starting", ChangedAt = DateTimeOffset.UtcNow }, stoppingToken);
                }
                finally { Gate.Release(); }
            }
            catch (Exception failure) when (Known(failure))
            {
                logger.LogWarning("Automatic engine startup was not confirmed ({Failure}).",
                    failure is Refusal ? failure.Message : failure.GetType().Name);
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static async Task<Guid> ObserveNewBoot(StartupSetting setting, CancellationToken stoppingToken)
    {
        // SCM can start the management service before the startup event is available.
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                Guid boot = WindowsBootIdentity.Current();
                if (setting.NeedsAttempt(boot)) return boot;
                if (attempt == 10) return Guid.Empty;
            }
            catch (InvalidDataException) when (attempt < 10) { }
            await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken);
        }
    }

    [SupportedOSPlatform("windows")]
    private static async Task StartAtWindowsBoot(string root, ConfigurationStore store, StartupSetting attempt, CancellationToken stoppingToken)
    {
        // Persist the boot claim before visiting SCM. A management-only restart cannot repeat a start request.
        SaveStartupSetting(root, attempt);
        string operation = Guid.NewGuid().ToString("N");
        const string reason = "Administrator-authorized engine startup after Windows boot";
        try
        {
            if (!store.Read().Organizations.Any(org => org.Id == attempt.OrganizationId))
                throw new Refusal("invalid_engine_startup_scope");
            RequireEngineRestartAvailable(root, store);
            var owner = Owner(root);
            var scope = ReadEngineObservationScope(root);
            if (scope.Organization != attempt.OrganizationId) throw new Refusal("invalid_engine_startup_scope");
            var package = ReadRestartPackage(root, owner);
            using var service = new ServiceController(ServiceName);
            bool wasRunning = service.Status == ServiceControllerStatus.Running;
            if (!wasRunning)
            {
                if (service.Status != ServiceControllerStatus.Stopped) throw new Refusal("service_not_stopped");
                stoppingToken.ThrowIfCancellationRequested();
                Audit(root, operation, "boot-start-requested", attempt.Actor, reason);
                if (Owner(root) != owner) throw new Refusal("owned_files_changed");
                service.Start();
                await Wait(service, ServiceControllerStatus.Running);
            }
            if (!await WaitForObservedEngine(scope) || Owner(root) != owner || ReadRestartPackage(root, owner) != package)
                throw new Refusal("engine_startup_observation_unavailable");
            service.Refresh();
            if (service.Status != ServiceControllerStatus.Running) throw new Refusal("service_not_running");
            string outcome = wasRunning ? "already_running" : "verified";
            Audit(root, operation, wasRunning ? "boot-already-running" : "boot-start-verified", attempt.Actor, reason);
            SaveStartupSetting(root, attempt with { Outcome = outcome, ChangedAt = DateTimeOffset.UtcNow });
        }
        catch (Exception failure) when (Known(failure))
        {
            SaveStartupSetting(root, attempt with { Outcome = "error", ChangedAt = DateTimeOffset.UtcNow });
            WriteAuditRecord(Path.Combine(root, $"engine-provision-{operation}-boot-start-error.json"),
                new { operationId = operation, actor = attempt.Actor, reason, at = DateTimeOffset.UtcNow,
                    diagnostic = failure is Refusal ? failure.Message : failure.GetType().Name });
            throw;
        }
    }

    private static void RecordBootStop(string root, bool removing)
    {
        // These controls remain usable when the optional startup record or system log cannot be read.
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            if (LoadStartupSetting(root) is not { Enabled: true } setting) return;
            var saved = removing ? setting with { Enabled = false, Outcome = "disabled" } :
                setting with { LastBoot = WindowsBootIdentity.Current(), Outcome = "stopped_manually" };
            SaveStartupSetting(root, saved with { ChangedAt = DateTimeOffset.UtcNow });
        }
        catch (Exception failure) when (!removing && Known(failure)) { }
    }
}
