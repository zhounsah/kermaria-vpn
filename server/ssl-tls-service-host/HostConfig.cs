using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.ServerTls;

internal sealed record HostConfig(string Schema, string Scope, string EnginePath, string EngineSha256,
    string SignerSha256, string EngineConfig, string LogDirectory, int StartSeconds, int ShutdownSeconds, string? ReleaseManifest = null)
{
    internal const string ServiceName = "KermariaVpnServerLabEngine";
    internal static bool Local(string? path) => path is { Length: > 3 } && Path.IsPathFullyQualified(path) &&
        !path.StartsWith(@"\\", StringComparison.Ordinal) && path.AsSpan(2).IndexOf(':') < 0 &&
        string.Equals(Path.GetFullPath(path), path, StringComparison.OrdinalIgnoreCase);

    internal static HostConfig Parse(byte[] bytes)
    {
        if (bytes.Length is < 2 or > 16384) throw new InvalidDataException("Host configuration size invalid");
        using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 3 });
        if (doc.RootElement.ValueKind != JsonValueKind.Object || doc.RootElement.EnumerateObject().GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase).Any(g => g.Count() != 1))
            throw new InvalidDataException("Duplicate host configuration field");
        var value = doc.Deserialize<HostConfig>(new JsonSerializerOptions(JsonSerializerDefaults.Web) {
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true }) ?? throw new InvalidDataException();
        bool Hash(string? text) => text is { Length: 64 } && text.All(Uri.IsHexDigit);
        if (value.Schema != "kermaria-server-tls-host-v1" || value.Scope != "LAB_ONLY" ||
            !Local(value.EnginePath) || !Local(value.EngineConfig) || !Local(value.LogDirectory) ||
            !string.Equals(Path.GetFileName(value.EnginePath), "kvp-server-tls-windows.exe", StringComparison.OrdinalIgnoreCase) ||
            !(Hash(value.EngineSha256) || (value.EngineSha256 == "" && Local(value.ReleaseManifest))) || !Hash(value.SignerSha256) || value.StartSeconds is < 1 or > 30 || value.ShutdownSeconds is < 1 or > 20)
            throw new InvalidDataException("Invalid TLS host configuration");
        var engineDirectory = Path.GetDirectoryName(value.EnginePath)!;
        if (!string.Equals(Path.GetFileName(engineDirectory), "engine", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Engine must use the edition engine directory");
        var release = Path.GetDirectoryName(engineDirectory)!;
        var binaries = release.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        bool InRelease(string path) => path.TrimEnd(Path.DirectorySeparatorChar).Equals(release, StringComparison.OrdinalIgnoreCase) || path.StartsWith(binaries, StringComparison.OrdinalIgnoreCase);
        if (InRelease(value.EngineConfig) || InRelease(value.LogDirectory))
            throw new InvalidDataException("Persistent configuration/logs must be outside release binaries");
        if (value.ReleaseManifest is { } manifest && (!Local(manifest) ||
            !string.Equals(Path.GetDirectoryName(manifest), Path.GetDirectoryName(Path.GetDirectoryName(value.EnginePath)), StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(Path.GetFileName(manifest), "manifest.json", StringComparison.Ordinal)))
            throw new InvalidDataException("Release manifest must accompany immutable binaries");
        return value;
    }

    internal static HostConfig LoadProtected(string path)
    {
        if (!Local(path)) throw new InvalidDataException("Local host configuration required");
        Protection.Directory(Path.GetDirectoryName(path)!); Protection.File(path, true);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length > 16384) throw new InvalidDataException("Host configuration too large");
        using var data = new MemoryStream(); input.CopyTo(data);
        var config = Parse(data.ToArray());
        Protection.Directory(Path.GetDirectoryName(config.EnginePath)!); Protection.File(config.EnginePath);
        Protection.Directory(Path.GetDirectoryName(config.EngineConfig)!); Protection.File(config.EngineConfig, true);
        Protection.Directory(config.LogDirectory);
        if (config.ReleaseManifest is not null) Protection.File(config.ReleaseManifest);
        return config;
    }

    internal string ExpectedEngineHash()
    {
        if (ReleaseManifest is null) return EngineSha256;
        using var input = new FileStream(ReleaseManifest, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is < 2 or > 1048576) throw new InvalidDataException("Release manifest size invalid");
        using var document = JsonDocument.Parse(input);
        var root = document.RootElement;
        if (root.GetProperty("scope").GetString() != "LAB_ONLY") throw new InvalidDataException("Release scope invalid");
        var matches = root.GetProperty("files").EnumerateArray().Where(file => file.GetProperty("path").GetString() == "engine/kvp-server-tls-windows.exe").ToArray();
        if (matches.Length != 1 || matches[0].GetProperty("codeSigned").GetBoolean() != true) throw new InvalidDataException("Engine manifest entry invalid");
        string hash = matches[0].GetProperty("sha256").GetString() ?? "";
        if (hash.Length != 64 || !hash.All(Uri.IsHexDigit)) throw new InvalidDataException("Engine hash invalid");
        return hash;
    }

    internal FileStream LockAndVerifyBinary()
    {
        var input = new FileStream(EnginePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(input), Convert.FromHexString(ExpectedEngineHash())))
                throw new InvalidDataException("Engine hash mismatch");
            input.Position = 0;
            UpdatePackageAuthenticode.Verify(EnginePath, input, SignerSha256);
            return input;
        }
        catch { input.Dispose(); throw; }
    }

    internal ProcessStartInfo ProcessInfo()
    {
        var info = new ProcessStartInfo(EnginePath) { UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            WorkingDirectory = Path.GetDirectoryName(EngineConfig)! };
        foreach (var key in info.Environment.Keys.Where(k => k.StartsWith("KVPN_", StringComparison.OrdinalIgnoreCase)).ToArray()) info.Environment.Remove(key);
        info.ArgumentList.Add("--run-service"); info.ArgumentList.Add(EngineConfig);
        return info;
    }
}
