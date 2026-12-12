using System.Runtime.InteropServices;
using System.Reflection;
using Kermaria.Configuration;
using Kermaria.NetworkAccess;

// The commercial host must authenticate every route in this group before calling Map.
public static class CommercialAdministrationApi
{
    private sealed record Feature(string Id, string Implementation, string Runtime, string Qualification, string? Reason = null);
    private static Feature FeatureState(string id, string implementation, string runtime, string? reason = null) =>
        new(id, implementation, runtime, "unverified", reason);

    public static void Map(WebApplication app, ConfigurationStore store, string root, Func<string> actor)
    {
        var group = app.MapGroup("/api/v1/administration");
        group.MapGet("/capabilities", async (HttpContext context) => {
            string runtime = await SessionRuntime(store, root, context.RequestAborted);
            string listenersRuntime = await Runtime(store, root, true, context.RequestAborted);
            var (portsRuntime, bridgesRuntime) = await PortAndBridgeRuntime(store, root, context.RequestAborted);
            return Results.Json(new { schema = 1, features = new[] {
                FeatureState("updates", "available", CommercialUpdatesApi.Runtime(store, root), "signed_import_only_delivery_not_connected"),
                FeatureState("ha", "unavailable", "unavailable", "no_commercial_cluster_observation"),
                FeatureState("diagnostics", "available", "configured", "local_process_observation_only"),
                FeatureState("protocols", "available", listenersRuntime, "runtime_listener_observations_not_interoperability_qualification"),
                FeatureState("clients", "available", runtime, "effective_sessions_only_no_client_inventory"),
                FeatureState("ports", "available", portsRuntime, "engine_policy_admission_not_connectivity"),
                FeatureState("network", "unavailable", "unavailable", "configured_objects_do_not_prove_runtime"),
                FeatureState("bridges", "available", bridgesRuntime, "bridge_handle_observation_not_connectivity"),
                FeatureState("radius", "available", CommercialRadiusApi.Runtime(store, root), "radius_1_1_configuration_not_admission")
            }});
        });
        group.MapGet("/diagnostics", () => Results.Json(new {
            available = true, source = "management_process", observedAt = DateTimeOffset.UtcNow,
            os = RuntimeInformation.OSDescription, architecture = RuntimeInformation.ProcessArchitecture.ToString(),
            processUptimeSeconds = Math.Max(0, (long)(DateTimeOffset.UtcNow - System.Diagnostics.Process.GetCurrentProcess().StartTime.ToUniversalTime()).TotalSeconds),
            observedAssemblyVersion = typeof(CommercialControl).Assembly.GetName().Version?.ToString(),
            observedProductVersion = typeof(CommercialControl).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion,
            sourceCommit = (string?)null, sourceCommitVerification = "unavailable",
            engineState = "unavailable", vpnConnectivity = "unavailable"
        }));
        group.MapGet("/configuration-audit", () =>
        {
            try { return Results.Json(new { source = "configuration_history", entries = store.ReadRecentChanges() }); }
            catch (Exception e) when (StorageFailure(e)) { return Unavailable("configuration_history_unavailable"); }
        });
        group.MapGet("/protocols", async (HttpContext context) => {
            CommercialSessionsApi.RuntimeOrganization[]? observed = null;
            string? reason = null;
            try { observed = await CommercialSessionsApi.ReadAdministrationRuntime(store, root, true, context.RequestAborted); }
            catch (Exception e) when (StorageFailure(e)) { reason = "engine_connection_configuration_unavailable"; }
            bool runtimeAvailable = observed?.Any(x => x.State == "observed") == true;
            if (reason is null && !runtimeAvailable) reason = "no_listener_runtime_observed";
            return Results.Json(new { available = true, source = "compiled_contract_and_engine_listeners", runtimeAvailable, reason, organizations = observed, protocols = new[] {
            new { id = "tls-tcp", implementation = "available", qualification = "unverified", reason = "runtime_per_organization" },
            new { id = "quic", implementation = "unavailable", qualification = "unverified", reason = "commercial_integration_unqualified" },
            new { id = "wss", implementation = "available", qualification = "unverified", reason = "runtime_per_organization" },
            new { id = "openvpn", implementation = "unavailable", qualification = "unverified", reason = OpenVpnCommunityInventory.Read() },
            new { id = "sstp", implementation = "unavailable", qualification = "unverified", reason = "commercial_integration_unqualified" }
        }});
        });
        group.MapGet("/ports", async (HttpContext context) => {
            try { var observed = await CommercialSessionsApi.ReadAdministrationRuntime(store, root, false, context.RequestAborted); return Results.Json(new { available = true, source = "engine_status", organizations = observed }); }
            catch (Exception e) when (StorageFailure(e)) { return Unavailable("engine_connection_configuration_unavailable"); }
        });
        group.MapGet("/sessions", async (HttpContext context) => {
            try {
                var organizations = await CommercialSessionsApi.ReadAdministrationSessions(store, root, context.RequestAborted);
                return Results.Json(new { available = true, source = "effective_engine_sessions", organizations });
            } catch (Exception e) when (StorageFailure(e)) { return Unavailable("engine_connection_configuration_unavailable"); }
        });
        group.MapGet("/clients", async (HttpContext context) => {
            try {
                var organizations = await CommercialSessionsApi.ReadAdministrationSessions(store, root, context.RequestAborted);
                return Results.Json(new { available = true, source = "effective_engine_sessions", inventoryAvailable = false, organizations });
            } catch (Exception e) when (StorageFailure(e)) { return Unavailable("engine_connection_configuration_unavailable"); }
        });
        group.MapGet("/updates", () => Results.Json(new { available = true, runtime = CommercialUpdatesApi.Runtime(store, root), qualification = "unverified", delivery = "unavailable" }));
        group.MapGet("/ha", () => Unavailable("no_commercial_cluster_observation"));
        CommercialUpdatesApi.Map(app, store, root, actor);
    }

    private static async Task<string> SessionRuntime(ConfigurationStore store, string root, CancellationToken cancellation)
    {
        try {
            var organizations = await CommercialSessionsApi.ReadAdministrationSessions(store, root, cancellation);
            if (organizations.Any(x => x.State == "observed")) return "configured";
            return organizations.Any(x => x.State == "unavailable") ? "unavailable" : "unconfigured";
        } catch (Exception e) when (StorageFailure(e)) { return "unavailable"; }
    }
    private static async Task<string> Runtime(ConfigurationStore store, string root, bool listeners, CancellationToken cancellation)
    {
        try { var organizations = await CommercialSessionsApi.ReadAdministrationRuntime(store, root, listeners, cancellation); if (organizations.Any(x=>x.State == "observed")) return "configured"; return organizations.Any(x=>x.State == "unavailable") ? "unavailable" : "unconfigured"; }
        catch (Exception e) when (StorageFailure(e)) { return "unavailable"; }
    }
    private static async Task<(string Ports, string Bridges)> PortAndBridgeRuntime(ConfigurationStore store, string root, CancellationToken cancellation)
    {
        try {
            var organizations = await CommercialSessionsApi.ReadAdministrationRuntime(store, root, false, cancellation);
            var ports = organizations.Select(x => x.Data).OfType<CommercialSessionsApi.PortRuntime>().ToArray();
            var bridges = ports.Select(x => x.Bridges).OfType<CommercialSessionsApi.StatusBridge[]>().ToArray();
            bool unknown = organizations.Any(x => x.State == "unavailable");
            return (
                ports.Length > 0 ? "configured" : unknown ? "unavailable" : "unconfigured",
                bridges.Any(x => x.Length > 0) ? "configured" :
                    unknown || ports.Length != bridges.Length ? "unavailable" : "unconfigured"
            );
        } catch (Exception e) when (StorageFailure(e)) { return ("unavailable", "unavailable"); }
    }
    private static bool StorageFailure(Exception e) => e is IOException or UnauthorizedAccessException or InvalidDataException or System.Text.Json.JsonException or System.Security.SecurityException or NotSupportedException or OverflowException;
    private static IResult Unavailable(string reason) => Results.Json(new { available = false, reason }, statusCode: 503);
}
