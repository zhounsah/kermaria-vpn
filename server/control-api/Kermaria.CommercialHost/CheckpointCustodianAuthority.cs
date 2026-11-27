using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.Configuration;

public static partial class EngineProvisionApi
{
    internal static async Task<byte[]> RunCheckpointCustodian(string root, byte[] input, CancellationToken stop)
    {
        var payload = VerifyPayload();
        string tool = Path.Combine(Path.GetDirectoryName(payload.Engine)!, "kvp-commercial-authority.exe");
        byte[] bytes = Read(payload.Manifest, 67108864, false);
        using var manifest = JsonDocument.Parse(bytes);
        var entries = manifest.RootElement.GetProperty("files").EnumerateArray()
            .Where(f => f.GetProperty("path").GetString() == "engine/kvp-commercial-authority.exe").ToArray();
        if (entries.Length != 1) throw new InvalidDataException("Commercial policy authority is not installed");
        string hash = entries[0].GetProperty("sha256").GetString() ?? throw new InvalidDataException();
        return await CommercialPolicyAuthoringApi.RunCheckpointCustodianVerified(tool, hash, payload.Signer, root, input, stop);
    }
}

public static partial class CommercialPolicyAuthoringApi
{
    internal static async Task<byte[]> RunCheckpointCustodianVerified(string executable, string executableSha256,
        string signerSha256, string root, byte[] input, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(executable) ||
            !Path.IsPathFullyQualified(root) || root.StartsWith(@"\\", StringComparison.Ordinal) ||
            !string.Equals(Path.GetFullPath(root), root, StringComparison.OrdinalIgnoreCase) || input.Length > 16 * 1024 * 1024)
            throw new InvalidDataException("Invalid custodian configuration");
        StorageSecurity.Verify(executable, false);
        using var file = new FileStream(executable, FileMode.Open, FileAccess.Read, FileShare.Read);
        UpdatePackageAuthenticode.Verify(executable, file, signerSha256);
        file.Position = 0;
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(file), Convert.FromHexString(executableSha256)))
            throw new InvalidDataException("Authority executable mismatch");
        var start = new ProcessStartInfo(executable) { UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
        start.ArgumentList.Add("checkpoint-custodian");
        start.ArgumentList.Add(root);
        using var process = new Process { StartInfo = start };
        if (!process.Start()) throw new InvalidDataException("Custodian unavailable");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        var capture = CaptureHelper(process, timeout.Token);
        try
        {
            await process.StandardInput.BaseStream.WriteAsync(input, timeout.Token);
            process.StandardInput.Close();
            byte[] output = await capture;
            using var parsed = JsonDocument.Parse(output);
            ConfigurationStore.Unique(parsed.RootElement);
            return output;
        }
        catch
        {
            StopHelper(process);
            try { await capture; } catch { }
            throw;
        }
    }
}
