using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Update;

internal sealed record RecoveryBaseline(string DeploymentId, string TargetVersion, string PackageSha256,
    string ProductCode, string ProductVersion, string AgentSha256, string UpdaterSha256, string ProductTreeSha256);

internal static class RollbackVerification
{
    internal const string FileName = "recovery-baseline.v1.json";
    private static readonly JsonSerializerOptions Json = new()
    { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true };

    internal static void Capture(string staging, ApplyRecord request)
    {
        var product = WindowsInstallerInventory.Installed();
        if (!WindowsInstallerInventory.OwnsServiceExecutables(product.ProductCode)) throw new InvalidDataException("Composants MSI non confirmés");
        var (agent, updater) = Hashes();
        var baseline = new RecoveryBaseline(request.DeploymentId, request.Version, request.PackageSha256,
            product.ProductCode, product.Version.ToString(3), agent, updater, ProductTreeHash());
        Write(staging, baseline, ProtectedDirectory.Check, ProtectedDirectory.CheckFile);
    }

    internal static void Write(string staging, RecoveryBaseline baseline, Action<string> checkDir, Action<string> checkFile)
    {
        Validate(baseline); checkDir(staging);
        string path = Path.Combine(staging, FileName);
        // A pre-launch interruption may leave a baseline; it must still match exactly.
        if (File.Exists(path))
        {
            if (Read(staging, checkDir, checkFile) != baseline) throw new InvalidDataException("Référence de restauration différente");
            return;
        }
        using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        { JsonSerializer.Serialize(output, baseline, Json); output.Flush(true); }
        checkFile(path); checkDir(staging);
    }

    internal static RecoveryBaseline Read(string staging, Action<string> checkDir, Action<string> checkFile)
    {
        checkDir(staging); string path = Path.Combine(staging, FileName); checkFile(path);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 4096) throw new InvalidDataException("Référence de restauration invalide");
        using var document = JsonDocument.Parse(input); UpdateMetadata.NoDuplicates(document.RootElement);
        var baseline = document.RootElement.Deserialize<RecoveryBaseline>(Json) ?? throw new InvalidDataException("Référence absente");
        Validate(baseline); return baseline;
    }

    internal static bool Matches(RecoveryBaseline baseline, ApplyRecord state, string productCode, Version version,
        bool ownsExecutables, string agentHash, string updaterHash, string productTreeHash, bool healthy) =>
        state.ExitCode is not (null or 0 or 3010 or 1641) && (state.Phase is "installer_failed" or "installer_returned") &&
        baseline.DeploymentId == state.DeploymentId && baseline.TargetVersion == state.Version &&
        string.Equals(baseline.PackageSha256, state.PackageSha256, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(baseline.ProductCode, productCode, StringComparison.OrdinalIgnoreCase) &&
        baseline.ProductVersion == version.ToString(3) && ownsExecutables && healthy &&
        string.Equals(baseline.AgentSha256, agentHash, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(baseline.UpdaterSha256, updaterHash, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(baseline.ProductTreeSha256, productTreeHash, StringComparison.OrdinalIgnoreCase);

    internal static bool Verify(string staging, ApplyRecord state)
    {
        try
        {
            var baseline = Read(staging, ProtectedDirectory.Check, ProtectedDirectory.CheckFile);
            var product = WindowsInstallerInventory.Installed();
            bool owns = WindowsInstallerInventory.OwnsServiceExecutables(product.ProductCode);
            var (agent, updater) = Hashes();
            return Matches(baseline, state, product.ProductCode, product.Version, owns, agent, updater,
                ProductTreeHash(), UpdateHealth.Observe(true));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or
            System.Security.SecurityException or CryptographicException or System.ComponentModel.Win32Exception or ArgumentException or InvalidOperationException)
        { return false; }
    }

    private static (string Agent, string Updater) Hashes()
    {
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Kermaria VPN LAB_ONLY");
        string Hash(string folder, string name)
        {
            string dir = Path.Combine(root, folder), path = Path.Combine(dir, name);
            ProtectedDirectory.Check(dir); ProtectedDirectory.CheckFile(path);
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            return Convert.ToHexString(SHA256.HashData(stream));
        }
        return (Hash("agent", "Kermaria.Agent.exe"), Hash("updater", "Kermaria.Update.Service.exe"));
    }

    // Include every installed product file, not only the service entry points. The
    // fixed Program Files tree is MSI owned; mutable identities live elsewhere.
    internal static string ProductTreeHash()
    {
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Kermaria VPN LAB_ONLY");
        var pending = new Stack<string>(); pending.Push(root);
        var files = new List<string>();
        while (pending.Count != 0)
        {
            string directory = pending.Pop(); ProtectedDirectory.Check(directory);
            foreach (string child in Directory.EnumerateDirectories(directory))
            { ProtectedDirectory.Check(child); pending.Push(child); }
            foreach (string file in Directory.EnumerateFiles(directory))
            {
                ProtectedDirectory.CheckFile(file); files.Add(file);
                if (files.Count > 5000) throw new InvalidDataException("Arbre MSI trop grand");
            }
        }
        if (files.Count == 0) throw new InvalidDataException("Arbre MSI vide");
        files.Sort(StringComparer.OrdinalIgnoreCase);
        var lines = new StringBuilder();
        foreach (string path in files)
        {
            ProtectedDirectory.CheckFile(path);
            using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            string relative = Path.GetRelativePath(root, path).Replace('\\', '/').ToUpperInvariant();
            lines.Append(relative).Append('\0').Append(input.Length).Append('\0')
                .Append(Convert.ToHexString(SHA256.HashData(input))).Append('\n');
        }
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(lines.ToString())));
    }

    private static void Validate(RecoveryBaseline b)
    {
        static bool Hash(string? s) => s is { Length: 64 } && s.All(Uri.IsHexDigit);
        if (!Guid.TryParseExact(b.DeploymentId, "D", out var id) || id == Guid.Empty ||
            !ProductVersion.TryParse(b.TargetVersion, out _) || !Hash(b.PackageSha256) ||
            !Guid.TryParseExact(b.ProductCode, "B", out var product) || product == Guid.Empty ||
            b.ProductVersion is null || !WindowsInstallerInventory.TryMsiVersion(b.ProductVersion, out _) ||
            !Hash(b.AgentSha256) || !Hash(b.UpdaterSha256) || !Hash(b.ProductTreeSha256))
            throw new InvalidDataException("Référence de restauration invalide");
    }
}
