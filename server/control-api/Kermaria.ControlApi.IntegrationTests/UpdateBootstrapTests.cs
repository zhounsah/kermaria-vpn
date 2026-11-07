using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

public static class UpdateBootstrapTests
{
    public static void Run()
    {
        static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
        static void Reject(Action action, string message)
        {
            try { action(); } catch (Exception e) when (e is InvalidDataException or IOException or JsonException or CryptographicException) { return; }
            throw new Exception(message);
        }
        string? previousMode = Environment.GetEnvironmentVariable("KVPN_LAB_UPDATE_STORE");
        try
        {
            var settings = new LabSettings("", "", "org-lab", "", 0);
            Environment.SetEnvironmentVariable("KVPN_LAB_UPDATE_STORE", null);
            Check(UpdateStoreBootstrap.FromEnvironment(settings) is null, "Activation par défaut");
            Reject(() => UpdateStoreBootstrap.FromEnvironment(settings, true), "Initialisation sans opt-in acceptée");
            Environment.SetEnvironmentVariable("KVPN_LAB_UPDATE_STORE", "production");
            Reject(() => UpdateStoreBootstrap.FromEnvironment(settings), "Activation non LAB_ONLY acceptée");
        }
        finally { Environment.SetEnvironmentVariable("KVPN_LAB_UPDATE_STORE", previousMode); }
        using var catalog = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var package = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var root = Path.Combine(Path.GetTempPath(), "kvp-bootstrap-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(root, "store"));
        try
        {
            Action<string> dir = p => { if (!Directory.Exists(p)) throw new InvalidDataException(); };
            Action<string> file = p => { if (!File.Exists(p)) throw new InvalidDataException(); };
            var config = new JsonObject {
                ["schema"] = "kermaria-update-store-v1", ["mode"] = "LAB_ONLY", ["organization"] = "org-lab",
                ["catalogPublicKey"] = Convert.ToBase64String(catalog.ExportSubjectPublicKeyInfo()),
                ["packagePublicKey"] = Convert.ToBase64String(package.ExportSubjectPublicKeyInfo()) };
            var configPath = Path.Combine(root, "update-config.json");
            void Write(JsonObject value) => File.WriteAllText(configPath, value.ToJsonString());
            Write(config);
            Reject(() => { using var absent = UpdateStoreBootstrap.Open(root, "org-lab", false, dir, file); }, "Initialisation implicite acceptée");
            Reject(() => { using var wrong = UpdateStoreBootstrap.Open(root, "org-other", true, dir, file); }, "Autre organisation acceptée");
            var invalid = (JsonObject)config.DeepClone(); invalid["mode"] = "production"; Write(invalid);
            Reject(() => { using var wrong = UpdateStoreBootstrap.Open(root, "org-lab", true, dir, file); }, "Mode invalide accepté");
            invalid = (JsonObject)config.DeepClone(); invalid["catalogPublicKey"] = "AA=="; Write(invalid);
            Reject(() => { using var wrong = UpdateStoreBootstrap.Open(root, "org-lab", true, dir, file); }, "Clé invalide acceptée");
            invalid = (JsonObject)config.DeepClone(); invalid["authenticodeSignerSha256"] = new string('A', 64); Write(invalid);
            Reject(() => { using var wrong = UpdateStoreBootstrap.Open(root, "org-lab", true, dir, file); }, "Pin non canonique accepté");
            invalid = (JsonObject)config.DeepClone(); invalid["orderSignerCertificateSha256"] = new string('A', 64); Write(invalid);
            Reject(() => { using var wrong = UpdateStoreBootstrap.Open(root, "org-lab", true, dir, file); }, "Pin d'ordre non canonique accepté");
            Write(config);
            using (var initialized = UpdateStoreBootstrap.Open(root, "org-lab", true, dir, file))
            {
                Check(initialized.Store.Audit("org-lab").Length == 0, "État initial invalide");
                Reject(() => { using var concurrent = UpdateStoreBootstrap.Open(root, "org-lab", false, dir, file); }, "Verrou absent");
                invalid = (JsonObject)config.DeepClone(); invalid["packagePublicKey"] = config["catalogPublicKey"]!.GetValue<string>(); Write(invalid);
                Reject(() => initialized.Store.Audit("org-lab"), "Modification de configuration ignorée");
            }
            Write(config);
            using (var reopened = UpdateStoreBootstrap.Open(root, "org-lab", false, dir, file))
                Check(reopened.Store.Audit("org-lab").Length == 0, "Réouverture impossible");
            Reject(() => { using var duplicate = UpdateStoreBootstrap.Open(root, "org-lab", true, dir, file); }, "Réinitialisation acceptée");
            File.WriteAllText(Path.Combine(root, "store.binding"), new string('A', 64));
            Reject(() => { using var wrong = UpdateStoreBootstrap.Open(root, "org-lab", false, dir, file); }, "Liaison incorrecte acceptée");
            if (OperatingSystem.IsWindows())
                Reject(() => UpdateStorageProtection.CheckDirectory(root), "Répertoire utilisateur non protégé accepté");
        }
        finally { Directory.Delete(root, true); }
        Console.WriteLine("UpdateBootstrap : initialisation et échecs fermés vérifiés ; ACL positives simulées.");
    }
}
