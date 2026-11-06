using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

internal static class ProviderAuthorityTests
{
    public static string Body(long now) => JsonSerializer.Serialize(new
    {
        version = 1, mode = "LAB_ONLY", organization = "org-lab", source = "engine", scope = "engine_virtual_resources",
        coverage = "configured_resources_only", machineOwnership = "unavailable", activation = "unavailable", fallback = false,
        blockers = new[] { "machine_provider_inventory_missing", "os_route_ownership_missing", "os_dns_ownership_missing", "atomic_resource_reservation_missing", "continuous_certificate_revocation_missing", "independent_revision_anchor_missing" },
        inventory = new { provenance = "engine-" + new string('a', 32), epoch = 1, capturedAt = now, expiresAt = now + 5, policyRevision = 3,
            policySha256 = new string('b', 64), hubsObserved = 1, sessionsObserved = 1,
            ports = new[] { new { hubId = "hub-a", portId = 1, enabled = true, session = "admitted", generation = new string('c', 32) } },
            routerPorts = Array.Empty<object>() }
    });

    public static void Run()
    {
        RunRuntime();
        var now = DateTimeOffset.FromUnixTimeSeconds(2000);
        var body = Body(2000);
        ProviderAuthorityEvidence? Parse(string text, DateTimeOffset? time = null) => ProviderAuthorityContract.Parse(Encoding.UTF8.GetBytes(text), "org-lab", time ?? now);
        if (Parse(body) is null || Parse(body, now.AddSeconds(4)) is null || Parse(body, now.AddSeconds(5)) is not null || Parse(body, now.AddSeconds(-1)) is not null)
            throw new InvalidOperationException("fraîcheur exacte de l'autorité moteur non respectée");
        Action<JsonObject>[] corruptions = [
            o => o["organization"] = "org-other", o => o["activation"] = "connected", o => o["machineOwnership"] = "complete",
            o => o["fallback"] = true, o => o["scope"] = "machine", o => o.Remove("activation"), o => o["extra"] = true,
            o => o["blockers"] = new JsonArray(), o => o["inventory"]!["expiresAt"] = 2006,
            o => o["inventory"]!["epoch"] = 0, o => o["inventory"]!["sessionsObserved"] = 0,
            o => o["inventory"]!["provenance"] = new string('a', 32),
            o => o["inventory"]!["ports"]![0]!["session"] = "connected",
            o => o["inventory"]!["ports"]![0]!["generation"] = null,
            o => o["inventory"]!["ports"]![0]!["generation"] = new string('0', 32),
            o => o["inventory"]!["ports"]![0]!["session"] = "absent",
            o => ((JsonObject)o["inventory"]!["ports"]![0]!).Remove("enabled"),
            o => ((JsonArray)o["inventory"]!["ports"]!).Add(o["inventory"]!["ports"]![0]!.DeepClone()),
            o => o["inventory"]!["routerPorts"] = new JsonArray(o["inventory"]!["ports"]![0]!.DeepClone())
        ];
        foreach (var corrupt in corruptions)
        {
            var changed = JsonNode.Parse(body)!.AsObject(); corrupt(changed);
            if (Parse(changed.ToJsonString()) is not null) throw new InvalidOperationException("preuve d'autorité altérée acceptée");
        }
        foreach (var invalid in new[] { "", "null", body.Replace("\"epoch\":1", "\"epoch\":1,\"epoch\":1"),
            body.Replace("\"enabled\":true", "\"enabled\":true,\"Enabled\":false"), new string('x', 131073) })
            if (Parse(invalid) is not null) throw new InvalidOperationException("réponse d'autorité malformée acceptée");
        Console.WriteLine("PASS contrat autorité moteur : fraîcheur, portée, sessions, champs, doublons et limites");
    }

    public static string RuntimeBody(long now) => JsonSerializer.Serialize(new {
        version = 1, mode = "LAB_ONLY", organization = "org-lab", source = "engine", scope = "provider_held_lifecycle",
        activation = "unavailable", fallback = false, capturedAt = now,
        runs = new[] { new { providerId = "openvpn-lab", hubId = "hub-a", portId = 1, generation = new string('c', 32),
            policyRevision = 3, policySha256 = new string('b', 64), correlationId = new string('d', 32), phase = "held", observedAt = now,
            stopReason = (string?)null, backendPid = (uint?)123, activation = "unavailable" } }
    });

    private static void RunRuntime()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(2000); var body = RuntimeBody(2000);
        ProviderRuntimeEvidence? Parse(string text, DateTimeOffset? time = null) => ProviderRuntimeContract.Parse(Encoding.UTF8.GetBytes(text), "org-lab", time ?? now);
        if (Parse(body)?.Runs[0].Phase != "held" || Parse(body, now.AddSeconds(5)) is not null || Parse(body, now.AddSeconds(-1)) is not null)
            throw new InvalidOperationException("status historique runtime ou fraîcheur incorrects");
        Action<JsonObject>[] corruptions = [
            o => o["organization"] = "org-other", o => o["activation"] = "connected", o => o["fallback"] = true,
            o => o["scope"] = "machine", o => o.Remove("capturedAt"), o => o["runs"]![0]!["phase"] = "connected",
            o => o["runs"]![0]!["generation"] = new string('0', 32), o => o["runs"]![0]!["observedAt"] = 2001,
            o => o["runs"]![0]!["observedAt"] = 0, o => o["runs"]![0]!["policyRevision"] = 0,
            o => o["runs"]![0]!["backendPid"] = 0, o => o["runs"]![0]!["extra"] = true,
            o => o["runs"]![0] = null,
            o => o["runs"]![0]!["backendPid"] = null, o => o["runs"]![0]!["stopReason"] = "requested",
            o => o["runs"]![0]!["phase"] = "stopped", o => o["runs"]![0]!["correlationId"] = "invalid",
            o => ((JsonObject)o["runs"]![0]!).Remove("stopReason"),
            o => ((JsonArray)o["runs"]!).Add(o["runs"]![0]!.DeepClone())
        ];
        foreach (var corrupt in corruptions) {
            var changed = JsonNode.Parse(body)!.AsObject(); corrupt(changed);
            if (Parse(changed.ToJsonString()) is not null) throw new InvalidOperationException("status runtime altéré accepté");
        }
        var stopped = JsonNode.Parse(body)!.AsObject();
        stopped["runs"]![0]!["phase"] = "stopped"; stopped["runs"]![0]!["backendPid"] = null; stopped["runs"]![0]!["stopReason"] = "authority_lost";
        if (Parse(stopped.ToJsonString()) is null) throw new InvalidOperationException("arrêt historique après perte autorité refusé");
        stopped["runs"]![0]!["phase"] = "quarantine";
        stopped["runs"]![0]!["stopReason"] = "cleanup_unconfirmed";
        stopped["runs"]![0]!["observedAt"] = 1;
        if (Parse(stopped.ToJsonString())?.Runs[0] is not { Phase: "quarantine", StopReason: "cleanup_unconfirmed", ObservedAt: 1 })
            throw new InvalidOperationException("Quarantine historique doit rester exacte, même dans une capture fraîche");
        foreach (var invalid in new[] { "null", "", body.Replace("\"phase\":\"held\"", "\"phase\":\"held\",\"phase\":\"held\""),
            body.Replace("\"backendPid\":123", "\"BackendPid\":123,\"backendPid\":123"), new string('x', 131073) })
            if (Parse(invalid) is not null) throw new InvalidOperationException("runtime malformé ou ambigu accepté");
        Console.WriteLine("PASS contrat runtime : phases HOLD/arrêt, corrélation, fraîcheur et refus Connected");
    }
}
