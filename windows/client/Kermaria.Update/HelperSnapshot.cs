using System.Security.Cryptography;
using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Update;

internal sealed record HelperFile(string Name, long Size, string Sha256);
internal sealed record HelperManifest(string Schema, string Protocol, HelperFile[] Files);

// The source belongs to the locally installed MSI and is protected by OS ACLs.
// The manifest proves copy integrity and protocol compatibility, not code-signing identity.
internal static class HelperSnapshot
{
    internal const string ManifestName = "helper-manifest.json";
    internal const string Executable = "Kermaria.Update.ApplyLab.exe";
    internal const string Protocol = "kermaria-update-helper-auto-v2";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    { PropertyNameCaseInsensitive = false, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, MaxDepth = 6 };

    internal static string Materialize(string source, string root, Action<string> checkDir, Action<string> checkFile)
    {
        checkDir(source); checkDir(root);
        byte[] manifest = ReadManifest(source, checkFile);
        var files = Parse(manifest);
        string id = Convert.ToHexString(SHA256.HashData(manifest));
        string target = Path.Combine(root, id);
        if (Directory.Exists(target)) { Verify(target, id, checkDir, checkFile); return target; }
        string temporary = Path.Combine(root, ".incoming-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temporary); checkDir(temporary);
        foreach (var item in files)
        {
            string from = Path.Combine(source, item.Name), to = Path.Combine(temporary, item.Name);
            checkFile(from);
            using var input = new FileStream(from, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.SequentialScan);
            if (input.Length != item.Size) throw new InvalidDataException("Taille du helper incorrecte");
            using (var output = new FileStream(to, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, FileOptions.WriteThrough))
            { input.CopyTo(output); output.Flush(true); }
            checkFile(to); CheckDigest(to, item, checkFile);
        }
        string manifestPath = Path.Combine(temporary, ManifestName);
        using (var output = new FileStream(manifestPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        { output.Write(manifest); output.Flush(true); }
        checkFile(manifestPath); Verify(temporary, id, checkDir, checkFile);
        checkDir(root);
        // Never replace an existing release. Any interrupted temporary copy remains for inspection.
        Directory.Move(temporary, target);
        Verify(target, id, checkDir, checkFile);
        return target;
    }

    internal static void Verify(string path, string expectedId, Action<string> checkDir, Action<string> checkFile)
    {
        checkDir(path);
        var manifest = ReadManifest(path, checkFile);
        if (expectedId.Length != 64 || !expectedId.All(Uri.IsHexDigit) ||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(manifest), Convert.FromHexString(expectedId)))
            throw new InvalidDataException("Identité du snapshot helper incorrecte");
        var files = Parse(manifest);
        if (Directory.EnumerateDirectories(path).Any()) throw new InvalidDataException("Sous-répertoire helper interdit");
        var actual = Directory.EnumerateFiles(path).Select(Path.GetFileName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (actual.Count != files.Length + 1 || !actual.Contains(ManifestName) || files.Any(f => !actual.Contains(f.Name)))
            throw new InvalidDataException("Contenu du snapshot helper ambigu");
        foreach (var item in files) CheckDigest(Path.Combine(path, item.Name), item, checkFile);
    }

    private static byte[] ReadManifest(string directory, Action<string> checkFile)
    {
        string path = Path.Combine(directory, ManifestName); checkFile(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is <= 0 or > 128 * 1024) throw new InvalidDataException("Manifeste helper invalide");
        var bytes = new byte[(int)file.Length]; file.ReadExactly(bytes); return bytes;
    }
    private static HelperFile[] Parse(byte[] bytes)
    {
        using var doc = JsonDocument.Parse(bytes); UpdateMetadata.NoDuplicates(doc.RootElement);
        var manifest = doc.Deserialize<HelperManifest>(Json) ?? throw new InvalidDataException("Manifeste helper absent");
        if (manifest.Schema != "kermaria-helper-snapshot-v1" || manifest.Protocol != Protocol ||
            manifest.Files is null || manifest.Files.Length is < 1 or > 500 ||
            manifest.Files.Any(f => f is null || f.Name is null || f.Name.Length is < 1 or > 128 || f.Name is "." or ".." ||
                !f.Name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_') ||
                f.Name.Equals(ManifestName, StringComparison.OrdinalIgnoreCase) || f.Size is < 0 or > 512 * 1024 * 1024 ||
                f.Sha256 is null || f.Sha256.Length != 64 || !f.Sha256.All(Uri.IsHexDigit)) ||
            manifest.Files.Select(f => f.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() != manifest.Files.Length ||
            manifest.Files.Sum(f => f.Size) > 1024L * 1024 * 1024 ||
            !manifest.Files.Any(f => f.Name.Equals(Executable, StringComparison.OrdinalIgnoreCase)) ||
            !manifest.Files.Any(f => f.Name.Equals("Kermaria.Update.ApplyLab.dll", StringComparison.OrdinalIgnoreCase)) ||
            !manifest.Files.Any(f => f.Name.Equals("Kermaria.Update.dll", StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("Manifeste helper refusé");
        return manifest.Files;
    }
    private static void CheckDigest(string path, HelperFile expected, Action<string> checkFile)
    {
        checkFile(path);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.SequentialScan);
        if (input.Length != expected.Size || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(input), Convert.FromHexString(expected.Sha256)))
            throw new InvalidDataException("Empreinte helper incorrecte");
    }
    internal static void Probe(string directory)
    {
        var start = new ProcessStartInfo(Path.Combine(directory, Executable))
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, WorkingDirectory = directory };
        start.ArgumentList.Add("--protocol");
        using var process = Process.Start(start) ?? throw new IOException("Helper indisponible");
        if (!process.WaitForExit(15000))
        {
            try { process.Kill(true); } catch (InvalidOperationException) { }
            throw new InvalidDataException("Contrôle de protocole helper expiré");
        }
        if (process.ExitCode != 0 || process.StandardOutput.ReadToEnd() != Protocol + Environment.NewLine)
            throw new InvalidDataException("Protocole du binaire helper incompatible");
    }
}
