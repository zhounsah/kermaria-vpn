using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.ServerTls;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.ServerProduction;

internal static class VerifiedBinary
{
    internal static void VerifyManifest(ProductionConfig cfg)
    {
        using var stream = OpenHash(cfg.ManifestPath, cfg.ManifestSha256);
        if (stream.Length is < 2 or > 67108864) throw new InvalidDataException("Manifest size invalid");
        byte[] bytes = new byte[(int)stream.Length]; stream.ReadExactly(bytes);
        using var signature = new FileStream(Path.Combine(Path.GetDirectoryName(cfg.ManifestPath)!, "manifest.p7s"), FileMode.Open, FileAccess.Read, FileShare.Read);
        if (signature.Length is < 1 or > 1048576) throw new InvalidDataException("Manifest signature size invalid");
        byte[] encoded = new byte[(int)signature.Length]; signature.ReadExactly(encoded);
        var cms = new SignedCms(new ContentInfo(bytes), true); cms.Decode(encoded); cms.CheckSignature(true);
        if (cms.SignerInfos.Count != 1 || cms.SignerInfos[0].Certificate is not X509Certificate2 cert || !string.Equals(cert.Thumbprint, "77931DA59EA5084AA8538C084B816C2CBFEEA034", StringComparison.OrdinalIgnoreCase) || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(cert.RawData), Convert.FromHexString(cfg.SignerSha256))) throw new InvalidDataException("Manifest signer mismatch");
        using var chain = new X509Chain(); chain.ChainPolicy.RevocationMode = X509RevocationMode.Online; chain.ChainPolicy.RevocationFlag = X509RevocationFlag.EntireChain; chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag; chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.3"));
        if (!chain.Build(cert)) throw new InvalidDataException("Manifest signing chain invalid");
        using var doc = JsonDocument.Parse(bytes); var root = doc.RootElement;
        if (root.GetProperty("schema").GetString() != "kermaria-server-production-candidate-v1" || root.GetProperty("scope").GetString() != "PRODUCTION_TARGET_CANDIDATE" || root.GetProperty("version").GetString() != cfg.Version) throw new InvalidDataException("Manifest scope invalid");
        foreach (var (path, hash) in new[] { ("engine/kvp-server-production.exe", cfg.EngineSha256), ("guard/Kermaria.ProductionGuard.exe", cfg.GuardSha256) }) {
            var matches = root.GetProperty("files").EnumerateArray().Where(x => x.GetProperty("path").GetString() == path).ToArray();
            if (matches.Length != 1 || !string.Equals(matches[0].GetProperty("sha256").GetString(), hash, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Manifest binary binding invalid");
        }
    }
    internal static void ProtectTree(string directory)
    {
        Protection.Directory(directory);
        foreach (var file in Directory.EnumerateFiles(directory)) Protection.File(file);
        foreach (var sub in Directory.EnumerateDirectories(directory)) ProtectTree(sub);
    }
    internal static FileStream OpenHash(string path, string hash)
    {
        var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try {
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(input), Convert.FromHexString(hash))) throw new InvalidDataException("Binary digest mismatch");
            input.Position = 0; return input;
        } catch { input.Dispose(); throw; }
    }
    internal static FileStream Open(string path, string hash, string signer)
    {
        var input = OpenHash(path, hash);
        try { UpdatePackageAuthenticode.Verify(path, input, signer); return input; }
        catch { input.Dispose(); throw; }
    }
    internal static ProcessStartInfo ProcessInfo(ProductionConfig cfg)
    {
        // Bind the independently verified SCM config to the Rust guard inputs.
        using var stream = new FileStream(cfg.EngineConfig, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is < 2 or > 65536) throw new InvalidDataException("Engine configuration size invalid");
        using var document = JsonDocument.Parse(stream);
        var root = document.RootElement;
        foreach (var (name, expected) in new[] { ("guard_exe", cfg.GuardPath), ("guard_sha256", cfg.GuardSha256), ("receipt", cfg.ReceiptPath), ("receipt_sha256", cfg.ReceiptSha256), ("target_machine", cfg.TargetMachine), ("package_path", cfg.PackagePath), ("version", cfg.Version) })
            if (!string.Equals(root.GetProperty(name).GetString(), expected, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Engine and host guard bindings differ");
        var info = new ProcessStartInfo(cfg.EnginePath) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = Path.GetDirectoryName(cfg.EngineConfig)! };
        foreach (var key in info.Environment.Keys.Where(k => k.StartsWith("KVPN_", StringComparison.OrdinalIgnoreCase)).ToArray()) info.Environment.Remove(key);
        info.ArgumentList.Add("--run-service"); info.ArgumentList.Add(cfg.EngineConfig); return info;
    }
}
