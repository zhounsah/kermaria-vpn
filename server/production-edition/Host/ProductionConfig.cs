using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.ServerTls;

namespace Kermaria.ServerProduction;

public sealed record ProductionConfig(string Schema, string Scope, string Version, string Target, string TargetMachine,
    string EnginePath, string EngineSha256, string EngineConfig, string ReceiptPath,
    string ReceiptSha256, string PackageSha256, DateTimeOffset ExpiresUtc,
    string GuardPath, string GuardSha256, string SignerSha256, string PackagePath, string LogDirectory, int StartSeconds, int ShutdownSeconds,
    string ManifestPath, string ManifestSha256)
{
    private static bool ValidTarget(string value) => value.Length is >0 and <=253 && value.All(c=>char.IsAsciiLetterOrDigit(c)||c is '-' or '.');
    private static bool Hash(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);
    internal static bool Local(string? value) => value is { Length: > 3 } && Path.IsPathFullyQualified(value)
        && !value.StartsWith(@"\\", StringComparison.Ordinal) && value.AsSpan(2).IndexOf(':') < 0
        && string.Equals(Path.GetFullPath(value), value, StringComparison.OrdinalIgnoreCase);

    public static ProductionConfig Parse(byte[] bytes, DateTimeOffset now)
    {
        if (bytes.Length is < 2 or > 16384) throw new InvalidDataException("Configuration size invalid");
        using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 3 });
        if (doc.RootElement.ValueKind != JsonValueKind.Object || doc.RootElement.EnumerateObject().GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase).Any(g => g.Count() != 1))
            throw new InvalidDataException("Duplicate configuration field");
        var config = doc.Deserialize<ProductionConfig>(new JsonSerializerOptions(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true }) ?? throw new InvalidDataException();
        if (config.Schema != "kermaria-production-engine-host-v1" || config.Scope != "PRODUCTION_TARGET_CANDIDATE" || config.Version != "1.0.0" || config.Target != "Windows Server 2025 x64" || !ValidTarget(config.TargetMachine) || config.ExpiresUtc <= now || config.ExpiresUtc > now.AddDays(30) ||
            !Local(config.EnginePath) || !Local(config.EngineConfig) || !Local(config.ReceiptPath) || !Local(config.GuardPath) || !Local(config.PackagePath) || !Local(config.LogDirectory) || !Local(config.ManifestPath) || !Hash(config.ManifestSha256) || !Hash(config.EngineSha256) || !Hash(config.ReceiptSha256) || !Hash(config.PackageSha256) || !Hash(config.GuardSha256) || !Hash(config.SignerSha256) || config.StartSeconds is < 1 or > 30 || config.ShutdownSeconds is < 1 or > 20 ||
            !string.Equals(Path.GetFileName(config.EnginePath), "kvp-server-production.exe", StringComparison.OrdinalIgnoreCase) || !string.Equals(Path.GetFileName(config.GuardPath), "Kermaria.ProductionGuard.exe", StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Production configuration invalid");
        var release = Path.GetDirectoryName(Path.GetDirectoryName(config.EnginePath)!)!;
        if (!string.Equals(config.ManifestPath, Path.Combine(release, "manifest.json"), StringComparison.OrdinalIgnoreCase) || !string.Equals(config.GuardPath, Path.Combine(release, "guard", "Kermaria.ProductionGuard.exe"), StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Release layout invalid");
        bool InRelease(string path) => path.Equals(release, StringComparison.OrdinalIgnoreCase) || path.StartsWith(release.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
        if (InRelease(config.EngineConfig) || InRelease(config.ReceiptPath) || InRelease(config.LogDirectory)) throw new InvalidDataException("Persistent paths must remain outside release");
        return config;
    }
    public static ProductionConfig LoadProtected(string path)
    {
        if (!OperatingSystem.IsWindows() || !Local(path)) throw new InvalidDataException("Local Windows configuration required");
        Protection.Directory(Path.GetDirectoryName(path)!); Protection.File(path, true);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length > 16384) throw new InvalidDataException("Configuration too large");
        using var bytes = new MemoryStream(); input.CopyTo(bytes);
        var config = Parse(bytes.ToArray(), DateTimeOffset.UtcNow);
        foreach (var file in new[] { config.EnginePath, config.GuardPath, config.EngineConfig, config.PackagePath, config.ManifestPath, Path.Combine(Path.GetDirectoryName(config.ManifestPath)!, "manifest.p7s") }) { Protection.Directory(Path.GetDirectoryName(file)!); Protection.File(file, file == config.EngineConfig); }
        Protection.Directory(config.LogDirectory);
        return config;
    }
}
