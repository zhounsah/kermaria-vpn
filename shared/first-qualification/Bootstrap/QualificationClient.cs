using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Kermaria.L3Active.Client;
using Kermaria.ServiceProtocol;
using Microsoft.Win32.SafeHandles;

namespace Kermaria.FirstQualification;

internal static class QualificationClient
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
    private static async Task<string> Line(Stream stream, CancellationToken stop)
    {
        var bytes = new List<byte>(); byte[] one = new byte[1];
        while (bytes.Count <= 131072)
        {
            if (await stream.ReadAsync(one, stop) != 1) throw new EndOfStreamException();
            if (one[0] == 10) return new UTF8Encoding(false, true).GetString(bytes.ToArray());
            bytes.Add(one[0]);
        }
        throw new InvalidDataException("IPC response exceeds bound");
    }
    private static async Task<Response> Send(JsonElement root, string operation, string? profile)
    {
        if (operation != "Disconnect") RuntimeVerification.RevalidateContext(root);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(75));
        await using var pipe = new NamedPipeClientStream(".", ServiceNames.ControlPipe,
            PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation);
        await pipe.ConnectAsync(timeout.Token);
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint pid) || pid == 0) throw new IOException("Control service identity unavailable");
        // Verify the genuine canonical SCM server, never a fixture pipe ACK.
        var query = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"System32\WindowsPowerShell\v1.0\powershell.exe")) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string arg in new[] { "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop';Get-CimInstance Win32_Service -Filter \"Name='KermariaVpnService'\"|Select-Object ProcessId,StartName,State|ConvertTo-Json -Compress" }) query.ArgumentList.Add(arg);
        using var check = Process.Start(query) ?? throw new IOException("SCM observer unavailable");
        var output = check.StandardOutput.ReadToEndAsync(); var error = check.StandardError.ReadToEndAsync();
        try { await check.WaitForExitAsync(timeout.Token); } catch { check.Kill(true); throw; }
        string json = await output; _ = await error;
        if (check.ExitCode != 0 || json.Length > 32768) throw new IOException("SCM observation refused");
        using var service = JsonDocument.Parse(json);
        if (service.RootElement.GetProperty("ProcessId").GetUInt32() != pid || service.RootElement.GetProperty("State").GetString() != "Running" ||
            service.RootElement.GetProperty("StartName").GetString() is not ("LocalSystem" or @"NT AUTHORITY\SYSTEM")) throw new IOException("Pipe is not the actual LocalSystem service");
        using var process = Process.GetProcessById(checked((int)pid));
        string executable = process.MainModule?.FileName ?? throw new IOException("Service image unavailable");
        RuntimeVerification.Protected(executable);
        using var binary = new FileStream(executable, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!string.Equals(Convert.ToHexString(SHA256.HashData(binary)), root.GetProperty("clientWorkload").GetProperty("serviceExecutableSha256").GetString(), StringComparison.OrdinalIgnoreCase)) throw new IOException("Service binary differs from qualification artifact");
        UpdatePackageAuthenticode.Verify(executable, binary, RuntimeVerification.CodeSignerSha256);
        string challenge = await Line(pipe, timeout.Token);
        if (challenge.Length != 64 || !challenge.All(Uri.IsHexDigit)) throw new InvalidDataException("Invalid real service challenge");
        string request = ActiveProtocol.Request(operation, challenge, profile, operation == "Connect" ? VpnProtocols.Kermaria : null);
        await pipe.WriteAsync(Encoding.UTF8.GetBytes(request + "\n"), timeout.Token);
        return ActiveProtocol.Parse(await Line(pipe, timeout.Token), operation);
    }
    public static async Task RunAsync(JsonElement root)
    {
        var workload = root.GetProperty("clientWorkload");
        string proofPath = RuntimeVerification.BoundPublicFile(workload, "profileEvidencePath", "profileEvidenceSha256");
        using var proof = JsonDocument.Parse(File.ReadAllBytes(proofPath)); BenchAuthorization.Unique(proof.RootElement);
        string id = proof.RootElement.GetProperty("profileId").GetString() ?? "";
        if (id.Length is < 1 or > 64 || !id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') ||
            !BenchAuthorization.Hash(proof.RootElement.GetProperty("typedProfileSha256").GetString()) ||
            proof.RootElement.GetProperty("tlsTcpPort").GetInt32() != 9443) throw new InvalidDataException("Verified exact TCP9443 profile evidence missing");
        string profilesPath = RuntimeVerification.BoundPublicFile(workload, "installedProfilesPath", "installedProfilesSha256");
        var actual = Kermaria.Agent.ProductionProfileReview.Inspect(File.ReadAllBytes(profilesPath), id);
        var target = root.GetProperty("target");
        if (!string.Equals(actual.TypedHash, proof.RootElement.GetProperty("typedProfileSha256").GetString(), StringComparison.OrdinalIgnoreCase) ||
            actual.PhysicalPeerIp != target.GetProperty("peerIpv4Address").GetString() ||
            !target.GetProperty("guestIpv4Addresses").EnumerateArray().Any(x => x.GetString() == actual.PhysicalLocalIp))
            throw new InvalidDataException("Actual typed profile hash/physical endpoints differ from approved private bench");
        // Current policy signature/provenance is a mandatory prerequisite. The
        // actual service and Rust endpoint perform their own admission checks.
        var before = await Send(root, "Status", null);
        if (before.State != "Idle") throw new InvalidDataException("Existing session must not be replaced by qualification");
        bool requested = false;
        try
        {
            requested = true;
            _ = await Send(root, "Connect", id);
            for (int i = 0; i < 30; i++)
            {
                await Task.Delay(2000);
                var current = await Send(root, "Status", null);
                Console.WriteLine(JsonSerializer.Serialize(new { source = "actual_service_observation", state = current.State, nativeTrafficQualified = false, productionGo = false }));
                if (current.State == "Connected") break; // Observation, never IP/traffic proof.
                if (current.State is "Failed" or "Idle") throw new InvalidDataException("Native service did not admit a session");
            }
        }
        finally { if (requested) _ = await Send(root, "Disconnect", null); }
    }
}
