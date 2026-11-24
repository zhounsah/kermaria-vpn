using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;

public static partial class EngineProvisionApi
{
    [DllImport("kernel32.dll", EntryPoint = "MoveFileExW", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveHaFile(string existing, string destination, int flags);
    internal sealed record HaObservation(string State, DateTimeOffset? ObservedAt = null, string? Reason = null);
    private sealed record HaSetup(WindowsHaSettings Settings, string PeerToken, string? ZabbixToken);

    internal sealed class WindowsHaController(string root) : BackgroundService
    {
        private HaObservation observation = new("unconfigured");
        internal HaObservation Observation => Volatile.Read(ref observation);
        internal string Root => root;

        internal void Observe(string state, string? reason = null) =>
            Volatile.Write(ref observation, new(state, DateTimeOffset.UtcNow, reason));

        protected override async Task ExecuteAsync(CancellationToken stop)
        {
            if (!OperatingSystem.IsWindows()) return;
            while (!stop.IsCancellationRequested)
            {
                // Delay between attempts, including after a slow/missing peer.
                // A monitoring timeout must leave time for a manual operation.
                await Task.Delay(TimeSpan.FromSeconds(20), stop);
                try
                {
                    var settings = WindowsHaStorage.Settings(root);
                    var owner = WindowsHaStorage.Ownership(root, settings);
                    if (settings?.Peer is not { } peer) continue;
                    if (owner is not null)
                    {
                        using var service = new ServiceController(ServiceName);
                        if (owner.State != "active" || service.Status != ServiceControllerStatus.Running)
                            Observe("manual_required", "local_recovery_required");
                        continue;
                    }
                    bool problem;
                    try { problem = await WindowsHaObservations.ZabbixProblem(root, peer, stop); }
                    catch (Exception error) when (HaFailure(error) && !stop.IsCancellationRequested)
                    {
                        Observe("manual_required", "zabbix_unavailable");
                        continue;
                    }
                    if (!problem)
                    {
                        Observe("standby");
                        continue;
                    }
                    if (!await Gate.WaitAsync(0, stop)) continue;
                    try
                    {
                        if (WindowsHaStorage.Settings(root) != settings || WindowsHaStorage.Ownership(root, settings) is not null)
                            continue;
                        Observe("checking");
                        await Promote(root, settings, "Zabbix", "Zabbix trigger " + peer.TriggerId, manual: false, stop);
                        Observe("active");
                    }
                    finally { Gate.Release(); }
                }
                catch (Exception error) when (HaFailure(error) && !stop.IsCancellationRequested)
                {
                    Observe("manual_required", error is Refusal refusal ? refusal.Message : "local_recovery_required");
                }
            }
        }
    }

    internal static void MapWindowsHa(WebApplication app, WindowsHaController controller, Func<string> actor)
    {
        string root = controller.Root;
        app.MapGet("/api/v1/ha", () =>
        {
            if (!OperatingSystem.IsWindows())
                return Results.Json(new { state = "unavailable" });
            try
            {
                var settings = WindowsHaStorage.Settings(root);
                var owner = WindowsHaStorage.Ownership(root, settings);
                var observation = controller.Observation;
                return Results.Json(new
                {
                    state = settings?.Role switch
                    {
                        null => "unconfigured",
                        "primary" => owner is null ? "primary" : "primary_locked",
                        _ => owner?.State switch
                        {
                            "active" => observation.State switch
                            {
                                "active" => "active",
                                "manual_required" => "manual_required",
                                _ => "activation_recorded"
                            },
                            "starting" or "blocked" => "manual_required",
                            _ => observation.State == "unconfigured" ? "standby" : observation.State
                        }
                    },
                    role = settings?.Role, pairId = settings?.PairId, serviceAddress = settings?.ServiceAddress,
                    operation = owner?.Operation, observedAt = observation.ObservedAt, reason = observation.Reason
                });
            }
            catch (Exception error) when (HaFailure(error))
            {
                return Results.Json(new { state = "manual_required", reason = "invalid_ha_configuration" });
            }
        });

        app.MapGet("/api/v1/ha/interfaces", () => !OperatingSystem.IsWindows() ? Results.NotFound() :
            Results.Json(NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback && Guid.TryParse(adapter.Id, out _))
                .Select(adapter => new { id = Guid.Parse(adapter.Id), name = adapter.Name })));

        app.MapPut("/api/v1/ha/configuration", async (HttpContext context) =>
        {
            if (!OperatingSystem.IsWindows()) return Results.NotFound();
            if (!context.Request.HasJsonContentType() || context.Request.ContentLength is null or < 1 or > 8192)
                return Results.BadRequest();
            if (!await Gate.WaitAsync(0, context.RequestAborted))
                return Results.Conflict(new { error = "operation_in_progress" });
            try
            {
                if (WindowsHaStorage.Settings(root) is not null || WindowsHaStorage.Ownership(root, null) is not null)
                    throw new Refusal("ha_configuration_already_exists");
                string reason = CommercialAuditReason.Read(context);
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
                deadline.CancelAfter(TimeSpan.FromSeconds(5));
                using var document = await JsonDocument.ParseAsync(context.Request.Body, cancellationToken: deadline.Token);
                ConfigurationStore.Unique(document.RootElement);
                var setup = document.RootElement.Deserialize<HaSetup>(WindowsHaStorage.Json);
                if (setup?.Settings is null || !WindowsHaObservations.ValidCredential(setup.PeerToken) ||
                    (setup.Settings.Role == "standby" ? !WindowsHaObservations.ValidCredential(setup.ZabbixToken) : setup.ZabbixToken is not null))
                    return Results.BadRequest(new { error = "invalid_ha_configuration" });
                WindowsHaStorage.Validate(setup.Settings);
                VerifyOwnedInstallation(root);
                VerifyHaBinding(root, setup.Settings);
                using var service = new ServiceController(ServiceName);
                if (service.Status != ServiceControllerStatus.Stopped)
                    throw new Refusal("service_not_stopped");
                if (!NetworkInterface.GetAllNetworkInterfaces().Any(adapter =>
                    Guid.TryParse(adapter.Id, out var id) && id == setup.Settings.InterfaceId))
                    throw new Refusal("interface_missing");
                if (setup.Settings.Role == "standby" && !await WindowsHaAddress.IsAbsent(setup.Settings, deadline.Token))
                    throw new Refusal("standby_address_already_present");
                string operation = Guid.NewGuid().ToString("N");
                Audit(root, operation, "ha-configuration-requested", actor(), reason);
                SaveHaCredential(root, WindowsHaObservations.PeerToken, setup.PeerToken);
                if (setup.ZabbixToken is not null)
                    SaveHaCredential(root, WindowsHaObservations.ZabbixToken, setup.ZabbixToken);
                SaveHaFile(root, WindowsHaStorage.SettingsName,
                    JsonSerializer.SerializeToUtf8Bytes(setup.Settings, WindowsHaStorage.Json), replace: false);
                Audit(root, operation, "ha-configured", actor(), reason);
                return Results.Json(new { accepted = true });
            }
            catch (Exception error) when (HaFailure(error))
            {
                return Results.Conflict(new { error = error is Refusal refusal ? refusal.Message : "invalid_ha_configuration" });
            }
            finally { Gate.Release(); }
        });

        app.MapPost("/internal/ha/v1/ownership", async (HttpContext context) =>
        {
            if (!OperatingSystem.IsWindows() || !context.Request.IsHttps) return Results.NotFound();
            string nonce = context.Request.Headers["X-Kermaria-Ha-Nonce"].ToString();
            if (nonce.Length != 64 || !nonce.All(Uri.IsHexDigit)) return Results.BadRequest();
            string supplied = context.Request.Headers.Authorization.ToString();
            if (!supplied.StartsWith("Bearer ", StringComparison.Ordinal) || supplied.Length > 263) return Results.Unauthorized();
            try
            {
                string expected = WindowsHaObservations.Credential(root, WindowsHaObservations.PeerToken);
                if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(expected)),
                    SHA256.HashData(Encoding.UTF8.GetBytes(supplied[7..])))) return Results.Unauthorized();
                if (!await Gate.WaitAsync(0, context.RequestAborted)) return Results.Conflict();
                try
                {
                    var settings = RequireHa(root, "primary");
                    if (context.Request.Headers["X-Kermaria-Ha-Pair"].ToString() != settings.PairId.ToString("D"))
                        return Results.Conflict();
                    var owner = WindowsHaStorage.Ownership(root, settings);
                    VerifyOwnedInstallation(root);
                    using var config = JsonDocument.Parse(Read(EngineConfig(root), 65536, true));
                    string vpnGeneration = HaVpnGeneration(config.RootElement, settings);
                    if (context.Request.Headers["X-Kermaria-Ha-Generation"].ToString() != vpnGeneration)
                        return Results.Conflict();
                    using var service = new ServiceController(ServiceName);
                    if (service.Status != ServiceControllerStatus.Stopped) return Results.Conflict();
                    if (owner is null)
                    {
                        var operation = Guid.NewGuid();
                        Audit(root, operation.ToString("N"), "ha-primary-seal-requested", "HA peer",
                            "Authenticated peer requested ownership after the engine was observed stopped");
                        owner = NewOwnership(settings, "released", operation);
                        SaveHaOwnership(root, owner, replace: false);
                    }
                    service.Refresh();
                    if (service.Status != ServiceControllerStatus.Stopped) return Results.Conflict();
                    await WindowsHaAddress.Withdraw(settings, CancellationToken.None);
                    if (!await WindowsHaAddress.IsAbsent(settings, context.RequestAborted)) return Results.Conflict();
                    service.Refresh();
                    if (service.Status != ServiceControllerStatus.Stopped) return Results.Conflict();
                    return Results.Json(new WindowsHaObservations.Release(settings.PairId, settings.ServiceAddress,
                        settings.PrefixLength, nonce, owner.Operation, vpnGeneration));
                }
                finally { Gate.Release(); }
            }
            catch (Exception error) when (HaFailure(error)) { return Results.StatusCode(503); }
        });

        app.MapPost("/api/v1/ha/{action}", async (string action, HttpContext context) =>
        {
            if (!OperatingSystem.IsWindows() || action is not ("release" or "manual-promote")) return Results.NotFound();
            if (!await Gate.WaitAsync(0, context.RequestAborted))
                return Results.Conflict(new { error = "operation_in_progress" });
            try
            {
                string reason = CommercialAuditReason.Read(context);
                var settings = RequireHa(root, action == "release" ? "primary" : "standby");
                if (action == "release")
                    await Release(root, settings, actor(), reason);
                else
                {
                    if (context.Request.Headers["X-Kermaria-Ha-Isolated-Pair"].ToString() != settings.PairId.ToString("D"))
                        throw new Refusal("primary_isolation_confirmation_required");
                    await Promote(root, settings, actor(), reason, manual: true, CancellationToken.None);
                }
                controller.Observe(action == "release" ? "primary_locked" : "active");
                return Results.Json(new { accepted = true });
            }
            catch (Exception error) when (HaFailure(error))
            {
                string code = error is Refusal refusal ? refusal.Message : "local_recovery_required";
                controller.Observe("manual_required", code);
                return Results.Conflict(new { error = code });
            }
            finally { Gate.Release(); }
        });
    }

    private static bool HaFailure(Exception error) => Known(error) || error is HttpRequestException or FormatException;

    private static WindowsHaSettings RequireHa(string root, string role)
    {
        var settings = WindowsHaStorage.Settings(root);
        if (settings?.Role != role) throw new Refusal("ha_role_unconfigured");
        return settings;
    }

    private static WindowsHaOwnership NewOwnership(WindowsHaSettings settings, string state, Guid id) =>
        new(settings.PairId, state, settings.ServiceAddress, settings.PrefixLength, settings.InterfaceId, id);

    private static void SaveHaCredential(string root, string name, string credential)
    {
        string path = Path.Combine(root, name);
        if (File.Exists(path))
        {
            if (WindowsHaObservations.Credential(root, name) != credential)
                throw new Refusal("ha_existing_credential_conflict");
            return;
        }
        SaveHaFile(root, name, Encoding.ASCII.GetBytes(credential), replace: false);
    }

    private static void SaveHaOwnership(string root, WindowsHaOwnership value, bool replace) =>
        SaveHaFile(root, WindowsHaStorage.OwnershipName, JsonSerializer.SerializeToUtf8Bytes(value, WindowsHaStorage.Json), replace);

    private static void SaveHaFile(string root, string name, byte[] value, bool replace)
    {
        string path = Path.Combine(root, name);
        string pending = path + "." + Guid.NewGuid().ToString("N") + ".pending";
        Write(pending, value);
        const int writeThrough = 0x8, replaceExisting = 0x1;
        try
        {
            if (!MoveHaFile(pending, path, writeThrough | (replace ? replaceExisting : 0)))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        finally { if (File.Exists(pending)) File.Delete(pending); }
    }

    private static async Task Release(string root, WindowsHaSettings settings, string actor, string reason)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        VerifyOwnedInstallation(root);
        // Refuse to fence an unrelated pre-existing VPN engine.
        VerifyHaBinding(root, settings);
        var owner = WindowsHaStorage.Ownership(root, settings);
        string operation = Guid.NewGuid().ToString("N");
        Audit(root, operation, "ha-release-requested", actor, reason);
        if (owner is null) SaveHaOwnership(root, NewOwnership(settings, "released", Guid.Parse(operation)), replace: false);
        // The host reads the durable lock on every start. Publish proof only
        // after SCM has stopped the job and Windows no longer holds the address.
        using var service = new ServiceController(ServiceName);
        if (service.Status != ServiceControllerStatus.Stopped)
        {
            if (service.Status != ServiceControllerStatus.StopPending) service.Stop();
            await Wait(service, ServiceControllerStatus.Stopped);
        }
        await WindowsHaAddress.Withdraw(settings, CancellationToken.None);
        Audit(root, operation, "ha-release-completed", actor, reason);
    }

    private static void VerifyHaBinding(string root, WindowsHaSettings settings)
    {
        using var config = JsonDocument.Parse(Read(EngineConfig(root), 65536, true));
        if (config.RootElement.GetProperty("bind_ip").GetString() != settings.ServiceAddress)
            throw new Refusal("service_address_mismatch");
    }

    private static string HaVpnGeneration(JsonElement profile, WindowsHaSettings settings)
    {
        if (profile.GetProperty("bind_ip").GetString() != settings.ServiceAddress)
            throw new Refusal("service_address_mismatch");
        return Hash(JsonSerializer.SerializeToUtf8Bytes(new
        {
            organization = profile.GetProperty("policy_organization").GetString(),
            certificate = profile.GetProperty("server_certificate_sha256").GetString()!.ToUpperInvariant(),
            port = profile.GetProperty("port").GetInt32(),
            policy = Hash(Read(profile.GetProperty("policy_document").GetString()!, 1048576, false)),
            signature = Hash(Read(profile.GetProperty("policy_signature").GetString()!, 65536, false)),
            publicKey = Hash(Read(profile.GetProperty("policy_public_key").GetString()!, 65536, false))
        }));
    }

    private static async Task Promote(string root, WindowsHaSettings settings, string actor, string reason,
        bool manual, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var previous = WindowsHaStorage.Ownership(root, settings);
        if (previous is not null && (!manual || previous.State == "active"))
            throw new Refusal("local_ownership_already_recorded");
        EnsureNoPendingPolicyTransition(root);
        var owner = Owner(root);
        using var service = new ServiceController(ServiceName);
        if (service.Status != ServiceControllerStatus.Stopped) throw new Refusal("service_not_stopped");
        using var config = JsonDocument.Parse(Read(EngineConfig(root), 65536, true));
        var profile = config.RootElement;
        if (profile.GetProperty("bind_ip").GetString() != settings.ServiceAddress)
            throw new Refusal("service_address_mismatch");
        var operation = Guid.NewGuid();
        await RefreshInstalledPackage(root, owner, VerifyPayload(), service, operation.ToString("N"), actor, reason);

        Guid proof = Guid.Empty;
        if (!manual)
        {
            try { proof = await WindowsHaObservations.PeerRelease(root, settings, HaVpnGeneration(profile, settings), stop); }
            catch (Exception error) when (HaFailure(error) && !stop.IsCancellationRequested)
            {
                throw new Refusal("primary_release_unproven");
            }
        }
        Audit(root, operation.ToString("N"), manual ? "ha-manual-isolation-attested" :
            "ha-primary-release-" + proof.ToString("N"), actor, reason);
        var next = NewOwnership(settings, "starting", operation);
        SaveHaOwnership(root, next, previous is not null);
        try
        {
            // The write above consumes the automatic attempt. A restart after
            // an interrupted operation requires an operator to check the state.
            await WindowsHaAddress.Assign(settings, CancellationToken.None);
            using var permit = new EventWaitHandle(false, EventResetMode.ManualReset,
                WindowsHaStorage.StartPermitName(operation), out bool created);
            if (!created) throw new Refusal("startup_permit_conflict");
            service.Start();
            await Wait(service, ServiceControllerStatus.Running);
            if (!await VerifyHaEngine(root, profile, settings, service, actor, reason))
                throw new Refusal("vpn_readiness_unconfirmed");
            Audit(root, operation.ToString("N"), "ha-takeover-completed", actor, reason);
            SaveHaOwnership(root, next with { State = "active" }, replace: true);
        }
        catch (Exception error) when (HaFailure(error))
        {
            // Close admission for any subsequent SCM start even if cleanup fails.
            try
            {
                SaveHaOwnership(root, next with { State = "blocked" }, replace: true);
                service.Refresh();
                if (service.Status == ServiceControllerStatus.StartPending)
                    await Wait(service, ServiceControllerStatus.Running);
                service.Refresh();
                if (service.Status != ServiceControllerStatus.Stopped)
                {
                    if (service.Status != ServiceControllerStatus.StopPending) service.Stop();
                    await Wait(service, ServiceControllerStatus.Stopped);
                }
                await WindowsHaAddress.Withdraw(settings, CancellationToken.None);
                Audit(root, operation.ToString("N"), "ha-takeover-refused", actor, reason);
            }
            catch (Exception cleanup) when (HaFailure(cleanup)) { throw new Refusal("local_cleanup_unconfirmed"); }
            throw;
        }
    }

    private static async Task<bool> VerifyHaEngine(string root, JsonElement profile, WindowsHaSettings settings,
        ServiceController service, string actor, string reason)
    {
        if (!OperatingSystem.IsWindows()) return false;
        var admin = profile.GetProperty("administration");
        int port = profile.GetProperty("port").GetInt32();
        var endpoint = new IPEndPoint(IPAddress.Parse(settings.ServiceAddress), port);
        for (int attempt = 0; attempt < 10; attempt++)
        {
            service.Refresh();
            if (service.Status != ServiceControllerStatus.Running) return false;
            if (IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Contains(endpoint) &&
                await CommercialSessionsApi.ProbeAndSaveConnection(root, profile.GetProperty("policy_organization").GetString()!,
                    admin.GetProperty("port").GetInt32(), admin.GetProperty("control_token_file").GetString()!,
                    actor, reason, CancellationToken.None)) return true;
            await Task.Delay(350);
        }
        return false;
    }

    private static async Task PrepareWindowsHaAddress(string root)
    {
        var settings = WindowsHaStorage.Settings(root);
        var owner = WindowsHaStorage.Ownership(root, settings);
        if (settings is null) return;
        using var config = JsonDocument.Parse(Read(EngineConfig(root), 65536, true));
        string? address = config.RootElement.GetProperty("bind_ip").GetString();
        if (!WindowsHaStorage.CanStart(settings, owner, address) ||
            settings.Role == "standby" && owner?.State != "active")
            throw new Refusal("ha_ownership_not_granted");
        await WindowsHaAddress.Assign(settings, CancellationToken.None);
    }
}
