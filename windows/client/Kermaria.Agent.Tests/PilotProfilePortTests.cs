using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Agent;
using Kermaria.Client;

internal static class PilotProfilePortTests
{
    internal static void Run()
    {
        const string sid = "S-1-5-21-1-2-3-1001";
        // The same settings reader is used by the v2 machine-manifest loader.
        // No certificate, service, pipe, miniport or network operation is created.
        foreach (uint port in new uint[] { 1, 65535, 65536, int.MaxValue, (uint)int.MaxValue + 1, uint.MaxValue })
        {
            var fields = new Dictionary<string, string>
            {
                ["ENABLED"] = "LAB_ONLY", ["ACTIVE_TRIAL"] = "LAB_ONLY",
                ["LOCAL_IP"] = "198.18.10.3", ["REMOTE_IP"] = "198.18.10.1", ["REMOTE_PORT"] = "4433",
                ["LUID"] = "1", ["INSTANCE_ID"] = new string('1', 32), ["MAC"] = "020000000001",
                ["ORGANIZATION"] = "org", ["HUB"] = "hub", ["PORT"] = port.ToString(CultureInfo.InvariantCulture),
                ["VLAN"] = "10", ["SERVER_NAME"] = "server.lab.invalid",
                ["ROOT_SHA256"] = new string('A', 64), ["CLIENT_SHA256"] = new string('B', 64)
            };
            var settings = LabServiceSettings.Read(key => fields.GetValueOrDefault(key["KVPN_LAB_SESSION_".Length..]))
                ?? throw new Exception("Paramètres de test absents");
            Check(settings.Profile.Port == port && settings.Remote.Port == 4433, "Port virtuel confondu avec UDP");
            var profile = new Kermaria.Agent.PilotProfile("A", "A", [sid], settings);
            var controller = new PilotControllerLab([profile], _ => { },
                run: (_, _, _) => throw new Exception("Aucune session ne doit démarrer"), readiness: _ => "unavailable");
            var request = new PilotRequest(1, new string('A', 64), Guid.NewGuid(), "list", null, null, null);
            var response = controller.Handle(sid, request);
            string json = JsonSerializer.Serialize(response);
            var parsed = PilotControlClient.ParseResponse(json, request.requestId, expectProfiles: true);
            Check(parsed.Profiles.Single().Port == port && parsed.State == "Disconnected" &&
                parsed.Profiles[0].Readiness == "unavailable" && parsed.SessionId is null,
                "Identifiant de port virtuel ou état indisponible altéré");

            foreach (var invalidPort in new[] { "0", "-1", "4294967296", "1.5", "\"65536\"", "null" })
            {
                var invalid = JsonNode.Parse(json)!;
                invalid["profiles"]![0]!["port"] = JsonNode.Parse(invalidPort);
                try { PilotControlClient.ParseResponse(invalid.ToJsonString(), request.requestId, expectProfiles: true); }
                catch (System.IO.InvalidDataException) { continue; }
                throw new Exception("Port virtuel IPC invalide accepté : " + invalidPort);
            }
            var denied = controller.Handle(sid, request with { operation = "connect", profileId = "A", commandId = Guid.NewGuid() });
            Check(denied.result == "denied" && denied.errorCode == "profile_not_ready" && denied.state == "Disconnected",
                "Un port valide ne doit pas autoriser un profil indisponible");
        }
        Console.WriteLine("OK: 6 ports virtuels uint service → client, 36 entrées invalides refusées, sans session ni réseau (LAB_ONLY).");
    }

    private static void Check(bool condition, string reason)
    {
        if (!condition) throw new Exception(reason);
    }
}
