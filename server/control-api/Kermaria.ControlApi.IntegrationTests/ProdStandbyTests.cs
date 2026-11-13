using System.Security.Claims;
using System.Text.Json;

internal static class ProdStandbyTests
{
    internal static void Run()
    {
        static void Check(bool value, string reason)
        {
            if (!value) throw new InvalidOperationException(reason);
        }
        static void Reject(Action action, string reason)
        {
            try { action(); } catch (Exception exception) when (exception is InvalidDataException or JsonException) { return; }
            throw new InvalidOperationException(reason);
        }

        var root = Path.Combine(Path.GetTempPath(), "kvp-prod-standby-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var path = Path.Combine(root, "service.json");
            const string valid = """
                {"schema":"kermaria-prod-standby-v1","mode":"PROD_STANDBY","port":5089,
                 "webOrigin":"http://127.0.0.1:5089","allowedAdminGroupSid":"S-1-5-32-544",
                 "enableVpn":false,"enableProviderActivation":false,"enableRouting":false,"enableMachineEndpoint":false}
                """;
            void Write(string value) => File.WriteAllText(path, value);
            void Bad(string value, string reason) { Write(value); Reject(() => ProdStandbyConfig.Load(root,
                _ => { }, _ => { }), reason); }
            Write(valid);
            var config = ProdStandbyConfig.Load(root, _ => { }, _ => { });
            Check(config.Mode == "PROD_STANDBY" && config.Port == 5089 && !config.EnableVpn, "Mode passif refusé");
            Bad(valid.Replace("PROD_STANDBY", "LAB_ONLY"), "Mode LAB accepté");
            Bad(valid.Replace("\"enableVpn\":false", "\"enableVpn\":true"), "Tunnel accepté");
            Bad(valid.Replace("\"enableProviderActivation\":false", "\"enableProviderActivation\":true"), "Provider accepté");
            Bad(valid.Replace("\"enableRouting\":false", "\"enableRouting\":true"), "Routage accepté");
            Bad(valid.Replace("\"enableMachineEndpoint\":false", "\"enableMachineEndpoint\":true"), "Listener machine accepté");
            Bad(valid.Replace("S-1-5-32-544", "S-1-1-0"), "Groupe Everyone accepté");
            Bad(valid.Replace("5089", "5090"), "Port alternatif accepté");
            Bad(valid.Replace("\"enableVpn\":false", "\"enableVpn\":false,\"enableVpn\":false"), "Doublon accepté");
            Bad(valid.Replace("\"enableVpn\":false", "\"enableVpn\":false,\"unsafe\":true"), "Champ inconnu accepté");
            Bad(valid.Replace("\"enableRouting\":false,", ""), "Champ obligatoire absent accepté");
            Write(valid);
            Reject(() => ProdStandbyConfig.Load(root, _ => throw new InvalidDataException(), _ => { }), "ACL racine ignorée");
            Reject(() => ProdStandbyConfig.Load(root, _ => { }, _ => throw new InvalidDataException()), "ACL fichier ignorée");
            if (OperatingSystem.IsWindows())
                Check(!ProdStandbyServer.IsAllowed(new ClaimsPrincipal(new ClaimsIdentity("fixture")), "S-1-5-32-544"),
                    "Identité non Windows acceptée");
        }
        finally { Directory.Delete(root, true); }
        Console.WriteLine("ProdStandby : mode, désactivation réseau, groupe et ACL fail-closed vérifiés localement.");
    }
}
