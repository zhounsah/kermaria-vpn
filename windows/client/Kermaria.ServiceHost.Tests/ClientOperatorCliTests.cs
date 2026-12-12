using System.Text.Json;
using System.Reflection;
using Kermaria.ServiceProtocol;

internal static class ClientOperatorCliTests
{
    static void Check(bool value, string message) { if (!value) throw new Exception(message); }

    internal static async Task Run()
    {
        const string marker = "fixture-private-field";
        const string hash = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        string challenge = new('B', 64);
        var calls = new List<string>();
        JsonElement? connect = null;
        string auth = "CommercialCertificate";
        string connectResult = "accepted";
        bool badReply = false;
        bool throwOnConnect = false;
        bool managed = false;
        bool connected = false;
        string disconnectResult = "accepted";
        string profileId = "profil-1";
        int credentialCalls = 0;
        var fixtureAdapter = Guid.NewGuid();
        var services = ServiceNames.All.Select(name => new { Name = name, ScmState = "Running", IpcResponsive = (bool?)true, Detail = marker }).ToArray();
        Task<string> Exchange(Func<string, string> request, CancellationToken _)
        {
            string message = request(challenge);
            // Exercise the actual supervisor/tunnel request parser, without a service or pipe.
            var parser = Type.GetType("Kermaria.Agent.L3ActiveControlPipe, Kermaria.Agent", throwOnError: true)!
                .GetMethod("Parse", BindingFlags.Static | BindingFlags.NonPublic)!;
            parser.Invoke(null, [message, challenge]);
            using var document = JsonDocument.Parse(message);
            var root = document.RootElement;
            Check(root.GetProperty("Challenge").GetString() == challenge, "défi absent");
            string operation = root.GetProperty("Operation").GetString()!;
            string state = connected ? "Connected" : "Idle";
            calls.Add(operation);
            if (operation == "Connect")
            {
                connect = root.Clone();
                if (throwOnConnect) throw new IOException(marker);
            }
            object? profiles = operation == "ListProfiles" ? new[] { new { Id = "profil-1", DisplayName = "Profil 1", Protocol = "kermaria", Token = marker } } : null;
            object? info = operation == "ClientInfo" ? new {
                ProductVersion = "1", DeviceName = "fixture", EnrollmentState = "configured", UpdaterState = "Running",
                Profiles = new[] { new { Id = profileId, Name = "Profil 1", Server = "fixture.invalid", Organization = "fixture", ConfiguredAddress = (string?)null,
                    DnsServers = Array.Empty<string>(), Authentication = auth, Protocol = "kermaria", Hub = "fixture", EthernetDhcp = false, ProfileHash = hash } },
                AuthenticationMethods = Array.Empty<object>(), Token = marker,
                ServicesHealth = new { ObservedAt = DateTimeOffset.UtcNow, Services = services, TunnelState = state, DataPlaneState = "NotMeasured" }
            } : null;
            object? observation = connected ? new { Protocol = "kermaria", Transport = "tls_tcp", ProfileId = profileId,
                Organization = "fixture", Hub = "fixture", InterfaceIndex = 42, InterfaceId = fixtureAdapter.ToString(), LocalAddress = "192.0.2.1",
                AuthorizedPrefixes = Array.Empty<string>(), Routes = Array.Empty<object>(), DnsServers = Array.Empty<string>(), TxBytes = 17, RxBytes = 23,
                LastHandshake = (DateTimeOffset?)null, EvidenceScope = marker } : null;
            object? session = operation == "SessionStatus" ? new { Schema = VpnSessionContract.Schema, AttemptId = Guid.NewGuid(), State = state,
                RequestedProtocol = "kermaria", ProfileId = "profil-1", SubjectSid = marker, UpdatedAt = DateTimeOffset.UtcNow,
                Observation = observation, DisconnectReason = marker } : null;
            return Task.FromResult(JsonSerializer.Serialize(new { Version = 1, Mode = badReply ? "LAB_ONLY" : "ACTIVE_CANDIDATE", State = state,
                Result = operation == "Connect" ? connectResult : operation == "Disconnect" ? disconnectResult : "accepted", Profiles = profiles, Info = info, Session = session, Token = marker,
                ManagedAdapters = managed && operation == "ClientInfo" ? new ManagedAdapterInventory("unconfigured", null, []) : null,
                EthernetAdapters = operation == "EthernetAdapters" ? new[] { new { InterfaceGuid = fixtureAdapter, InterfaceIndex = 42, PnpId = marker } } : null }));
        }
        using var output = new StringWriter();
        using var error = new StringWriter();
        byte[] fixtureProtected = [1, 2, 3];
        ConsoleCredentials Credential() { credentialCalls++; return new("fixture-user", fixtureProtected); }
        async Task<int> Invoke(params string[] args)
        {
            output.GetStringBuilder().Clear(); error.GetStringBuilder().Clear(); calls.Clear(); connect = null;
            int result = await ClientOperatorCli.Run(args, Exchange, Credential, output, error);
            Check(!output.ToString().Contains(marker) && !error.ToString().Contains(marker), "champ privé ou erreur brute affiché");
            return result;
        }

        Check(await Invoke("status") == 0 && calls.SequenceEqual(["Status"]), "statut");
        Check(await Invoke("profiles") == 0 && calls.SequenceEqual(["ListProfiles"]) && output.ToString().Contains("profil-1"), "profils");
        Check(await Invoke("adapters") == 0 && calls.SequenceEqual(["EthernetAdapters"]) && output.ToString().Contains(fixtureAdapter.ToString()), "adaptateurs");
        Check(await Invoke("off") == 0 && calls.SequenceEqual(["Disconnect"]), "déconnexion");
        disconnectResult = "policy_disconnect_denied";
        Check(await Invoke("off") == 3 && output.ToString().Contains("policy_disconnect_denied"), "refus de déconnexion masqué");
        disconnectResult = "accepted";
        Check(await Invoke("diagnostics") == 0 && calls.SequenceEqual(["ClientInfo", "SessionStatus"]) && output.ToString().Contains("NotMeasured"), "diagnostics");
        connected = true;
        Check(await Invoke("diagnostics") == 0 && output.ToString().Contains("\"TxBytes\":17") && output.ToString().Contains("\"RxBytes\":23"), "diagnostics de session observée");
        connected = false;
        Check(await Invoke("on", "profil-1", "--layer", "3") == 0 && calls.SequenceEqual(["ClientInfo", "Connect"]), "connexion certificat");
        Check(connect!.Value.GetProperty("ExpectedProfileHash").GetString() == hash && connect.Value.GetProperty("Layer").GetInt32() == 3 &&
            connect.Value.GetProperty("Protocol").GetString() == "kermaria" && !connect.Value.TryGetProperty("Credentials", out _), "instantané ou paramètres de connexion");
        var adapter = Guid.NewGuid();
        Check(await Invoke("on", "profil-1", "--layer", "2", "--adapter", adapter.ToString()) == 0 &&
            connect!.Value.GetProperty("EthernetAdapter").GetGuid() == adapter, "connexion L2");
        Check(await Invoke("on", "profil-1", "--layer", "2") != 0 && calls.Count == 0, "L2 sans carte accepté");
        Check(await Invoke("on", "../invalide") == 2 && calls.Count == 0, "identifiant invalide accepté");
        Check(await Invoke("on", "profil-1", "--layer", "3", "--password", marker) != 0 && calls.Count == 0 && !error.ToString().Contains(marker), "argument secret accepté ou affiché");
        Check(await Invoke("status", marker) == 2 && calls.Count == 0 && !error.ToString().Contains(marker), "arguments surnuméraires acceptés");
        Check(await Invoke("on", "inexistant", "--layer", "3") == 3 && calls.SequenceEqual(["ClientInfo"]), "profil absent connecté");
        Check(await Invoke("on", "profil-1") == 2 && calls.SequenceEqual(["ClientInfo"]), "choix L2/L3 absent accepté");
        auth = "DirectoryPassword";
        Check(await Invoke("on", "profil-1", "--layer", "3") == 0 && connect!.Value.TryGetProperty("Credentials", out _) && fixtureProtected.All(b => b == 0), "identifiants non transmis ou non effacés");
        Check(!output.ToString().Contains("fixture-user"), "compte affiché");
        fixtureProtected = [4, 5, 6]; throwOnConnect = true;
        Check(await Invoke("on", "profil-1", "--layer", "3") == 4 && fixtureProtected.All(b => b == 0), "identifiants non effacés en cas d'erreur");
        throwOnConnect = false; connectResult = "policy_disconnect_denied";
        Check(await Invoke("on", "profil-1", "--layer", "3") == 3 && output.ToString().Contains("policy_disconnect_denied"), "refus non propagé");
        managed = true; connectResult = "accepted"; profileId = Guid.NewGuid().ToString("D");
        int previousCredentialCalls = credentialCalls;
        Check(await Invoke("on", profileId) == 0 && credentialCalls == previousCredentialCalls &&
            !connect!.Value.TryGetProperty("Credentials", out _) && !connect.Value.TryGetProperty("ExpectedProfileHash", out _) &&
            !connect.Value.TryGetProperty("Layer", out _), "connexion administrée incompatible avec le contrat local");
        Check(await Invoke("on", profileId, "--layer", "3") == 2 && calls.SequenceEqual(["ClientInfo"]), "choix local administré accepté");
        badReply = true;
        Check(await Invoke("status") == 4, "réponse de protocole invalide acceptée");
        Console.WriteLine("OK : commandes CLI, refus et données expurgées sur fixtures IPC ; aucun service sollicité.");
    }
}
