using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Security.AccessControl;
using System.Security.Principal;

public static class ControlApiServiceTests
{
    public static void Run()
    {
        static void Check(bool ok, string message) { if (!ok) throw new Exception(message); }
        static void Reject(Action action, string message)
        {
            try { action(); } catch (Exception e) when (e is InvalidDataException or JsonException or InvalidOperationException or IOException) { return; }
            throw new Exception(message);
        }
        var dir = Path.Combine(Path.GetTempPath(), "kvp-service-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            Action<string> checkDirectory = p => { if (!Directory.Exists(p)) throw new InvalidDataException(); };
            Action<string> checkFile = p => { if (!File.Exists(p)) throw new InvalidDataException(); };
            var cfg = new JsonObject {
                ["schema"] = "kermaria-control-service-v1", ["mode"] = "LAB_ONLY", ["organization"] = "org-lab", ["port"] = 5088,
                ["adminToken"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
                ["auditorToken"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
                ["webOrigin"] = "http://127.0.0.1:5088", ["enginePort"] = null, ["engineToken"] = "", ["controlToken"] = "",
                ["enableUpdateStore"] = false, ["machine"] = null };
            string path = Path.Combine(dir, "service.json");
            void Write(JsonObject input) => File.WriteAllText(path, input.ToJsonString());
            void Bad(string message, Action<JsonObject> edit)
            {
                var value = (JsonObject)cfg.DeepClone(); edit(value); Write(value);
                Reject(() => ControlApiServiceConfig.Load(dir, checkDirectory, checkFile), message);
            }
            Write(cfg);
            var config = ControlApiServiceConfig.Load(dir, checkDirectory, checkFile);
            Check(config.Mode == "LAB_ONLY" && !config.EnableUpdateStore && config.Settings(Path.Combine(dir, "audit")).Machine is null, "Configuration correcte refusée");
            Bad("Mode invalide accepté", x => x["mode"] = "production");
            Bad("Port nul accepté", x => x["port"] = 0);
            Bad("Jetons identiques acceptés", x => x["auditorToken"] = x["adminToken"]!.GetValue<string>());
            Bad("Champ inconnu accepté", x => x["unsafe"] = true);
            Bad("Paramètre absent accepté", x => x.Remove("enableUpdateStore"));
            Bad("Origine distante acceptée", x => x["webOrigin"] = "https://example.com");
            Bad("Racine d'enrôlement mal formée acceptée", x => x["updateEnrollmentRootSha256"] = "invalid");
            var rootOnly = (JsonObject)cfg.DeepClone(); rootOnly["updateEnrollmentRootSha256"] = new string('a', 64);
            Write(rootOnly);
            Check(ControlApiServiceConfig.Load(dir, checkDirectory, checkFile).Settings(Path.Combine(dir, "audit")).UpdateEnrollmentRootSha256 == new string('a', 64),
                "Ancre d'enrôlement sans moteur ni listener refusée");
            Write(cfg);
            File.WriteAllText(path, cfg.ToJsonString().Replace("\"mode\":\"LAB_ONLY\"", "\"mode\":\"LAB_ONLY\",\"mode\":\"LAB_ONLY\""));
            Reject(() => ControlApiServiceConfig.Load(dir, checkDirectory, checkFile), "Doublon accepté");
            Write(cfg);
            Reject(() => ControlApiServiceConfig.Load(dir, checkDirectory, _ => throw new InvalidDataException()), "ACL invalide acceptée");
            if (OperatingSystem.IsWindows())
            {
                Reject(() => UpdateStorageProtection.CheckDirectory(dir), "Répertoire utilisateur non protégé accepté");
                var acl = new FileSecurity();
                acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.ReadData, AccessControlType.Allow));
                ControlApiServiceConfig.CheckSecretAcl(acl);
                acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null), FileSystemRights.ReadData, AccessControlType.Allow));
                Reject(() => ControlApiServiceConfig.CheckSecretAcl(acl), "Lecture publique des jetons acceptée");
            }
            int checks = 0;
            using (var audit = new LabState(Path.Combine(dir, "audit.jsonl"), _ => { if (++checks > 4) throw new InvalidDataException(); }))
                Check(!audit.Audit(new Principal("admin", "admin", "org-lab"), "test", "", "attempt", "test"), "Audit accepte une protection perdue");
        }
        finally { Directory.Delete(dir, true); }
        Console.WriteLine("ControlApiService : configuration, protection et audit vérifiés localement ; SCM non exécuté.");
    }
}
