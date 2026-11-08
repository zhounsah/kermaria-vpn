using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kermaria.Update;

internal static class HelperSnapshotTests
{
    internal static void Run()
    {
        var states = new Queue<uint>([1, 2, 4]);
        LabMaintenance.WaitForUpdaterRunning(() => states.Dequeue(), () => { }, 3);
        try { LabMaintenance.WaitForUpdaterRunning(() => 1, () => { }, 2); throw new Exception("Démarrage SCM fictif accepté"); }
        catch (InvalidDataException) { }
        try { LabMaintenance.WaitForUpdaterRunning(() => 3, () => { }, 2); throw new Exception("Arrêt SCM accepté"); }
        catch (InvalidDataException) { }
        string root = Path.Combine(Path.GetTempPath(), "kvp-helper-" + Guid.NewGuid().ToString("N"));
        string source = Path.Combine(root, "source"), targetRoot = Path.Combine(root, "helper");
        Directory.CreateDirectory(source); Directory.CreateDirectory(targetRoot);
        try
        {
            string[] names = [HelperSnapshot.Executable, "Kermaria.Update.ApplyLab.dll", "Kermaria.Update.dll"];
            foreach (string name in names) File.WriteAllText(Path.Combine(source, name), "fixture-" + name);
            HelperFile Item(string name)
            {
                byte[] data = File.ReadAllBytes(Path.Combine(source, name));
                return new(name, data.Length, Convert.ToHexString(SHA256.HashData(data)));
            }
            var files = names.Select(Item).ToArray();
            void Manifest(HelperFile[] list, string protocol = HelperSnapshot.Protocol) =>
                File.WriteAllBytes(Path.Combine(source, HelperSnapshot.ManifestName), JsonSerializer.SerializeToUtf8Bytes(
                    new HelperManifest("kermaria-helper-snapshot-v1", protocol, list), new JsonSerializerOptions(JsonSerializerDefaults.Web)));
            void Dir(string path) { if (!Directory.Exists(path)) throw new InvalidDataException(); }
            void FileCheck(string path) { if (!File.Exists(path)) throw new InvalidDataException(); }
            void Reject(Action action) { try { action(); throw new Exception("Snapshot invalide accepté"); } catch (InvalidDataException) { } }
            Manifest(files);
            string first = HelperSnapshot.Materialize(source, targetRoot, Dir, FileCheck);
            if (first != HelperSnapshot.Materialize(source, targetRoot, Dir, FileCheck)) throw new Exception("Snapshot réutilisé incorrectement");
            string oldContent = File.ReadAllText(Path.Combine(first, names[2]));
            File.WriteAllText(Path.Combine(source, names[2]), "corrected-helper-dll");
            var corrected = names.Select(Item).ToArray(); Manifest(corrected);
            string second = HelperSnapshot.Materialize(source, targetRoot, Dir, FileCheck);
            if (second == first || File.ReadAllText(Path.Combine(first, names[2])) != oldContent || File.ReadAllText(Path.Combine(second, names[2])) != "corrected-helper-dll")
                throw new Exception("L'ancien snapshot a été modifié ou le nouveau n'a pas été lié");
            File.WriteAllText(Path.Combine(source, names[2]), oldContent); Manifest(files);
            File.WriteAllText(Path.Combine(first, names[0]), "altéré");
            Reject(() => HelperSnapshot.Materialize(source, targetRoot, Dir, FileCheck));
            if (File.ReadAllText(Path.Combine(first, names[0])) != "altéré") throw new Exception("Snapshot existant écrasé");
            Manifest(files, "unknown"); Reject(() => HelperSnapshot.Materialize(source, targetRoot, Dir, FileCheck));
            Manifest(files.Append(new HelperFile("../outside", 1, new string('A', 64))).ToArray());
            Reject(() => HelperSnapshot.Materialize(source, targetRoot, Dir, FileCheck));
            Manifest(files.Append(files[0]).ToArray()); Reject(() => HelperSnapshot.Materialize(source, targetRoot, Dir, FileCheck));
            var wrong = files.ToArray(); wrong[1] = wrong[1] with { Sha256 = new string('A', 64) };
            Manifest(wrong); Reject(() => HelperSnapshot.Materialize(source, targetRoot, Dir, FileCheck));
            if (Directory.EnumerateDirectories(targetRoot, ".incoming-*").Count() != 1) throw new Exception("Copie interrompue non conservée");
            string? published = Environment.GetEnvironmentVariable("KVPN_TEST_HELPER_SOURCE");
            if (!string.IsNullOrEmpty(published))
            {
                string realRoot = Path.Combine(root, "published-helper"); Directory.CreateDirectory(realRoot);
                string snapshot = HelperSnapshot.Materialize(published, realRoot, Dir, FileCheck);
                HelperSnapshot.Verify(snapshot, Path.GetFileName(snapshot), Dir, FileCheck);
                HelperSnapshot.Probe(snapshot);
            }
        }
        finally { Directory.Delete(root, true); }
    }
}
