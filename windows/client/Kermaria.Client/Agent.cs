using System.IO;
using System.IO.Pipes;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Kermaria.Client;

public record AdapterInfo(string Name, string State);
public record AgentSnapshot(string Mode, string VpnState, AdapterInfo[] Adapters);
public record Request(int Version, string Challenge, string Operation);
public static class Agent
{
    const string PipeName = "KermariaVpnLabReadOnlyV1";
    const string ServicePipe = "KermariaVpnLabServiceReadOnlyV1";
    const int MaxLine = 16384;
    public static Action<string>? AuditSink { get; set; }
    static void Audit(string result)
    {
        var entry = JsonSerializer.Serialize(new { timestamp = DateTimeOffset.UtcNow, mode = "LAB_ONLY", event_name = "inventory_read", result });
        if (AuditSink is null) Console.Error.WriteLine(entry); else AuditSink(entry);
    }
    static async Task<string> ReadLineAsync(Stream stream, CancellationToken token)
    {
        var bytes = new List<byte>();
        var one = new byte[1];
        while (bytes.Count < MaxLine)
        {
            if (await stream.ReadAsync(one, token) == 0) throw new EndOfStreamException();
            if (one[0] == 10) return Encoding.UTF8.GetString(bytes.ToArray());
            bytes.Add(one[0]);
        }
        throw new InvalidDataException("Message too large");
    }
    static Task WriteLineAsync(Stream stream, string value, CancellationToken token) =>
        stream.WriteAsync(Encoding.UTF8.GetBytes(value + "\n"), token).AsTask();

    public static async Task RunAsync(CancellationToken stop, bool service = false)
    {
        while (!stop.IsCancellationRequested)
        {
            await using var pipe = service ? CreateServicePipe() : new NamedPipeServerStream(PipeName, PipeDirection.InOut, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            await pipe.WaitForConnectionAsync(stop);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
            deadline.CancelAfter(TimeSpan.FromSeconds(3));
            try
            {
                // One request per connection; a fresh cryptographic challenge binds it to this connection.
                var challenge = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
                await WriteLineAsync(pipe, challenge, deadline.Token);
                var request = JsonSerializer.Deserialize<Request>(await ReadLineAsync(pipe, deadline.Token));
                if (request is null || request.Version != 1 || request.Operation != "inventory" ||
                    request.Challenge != challenge) { Audit("denied"); continue; }
                var adapters = NetworkInterface.GetAllNetworkInterfaces()
                    .Select(n => new AdapterInfo(n.Name, n.OperationalStatus.ToString())).ToArray();
                var snapshot = new AgentSnapshot("LAB_ONLY", "disconnected", adapters);
                await WriteLineAsync(pipe, SerializeSnapshot(snapshot), deadline.Token);
                Audit("allowed");
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or OperationCanceledException or JsonException or NetworkInformationException)
            { Audit("failed"); }
        }
    }
    // Never send a partial inventory or a response that the bounded reader cannot consume.
    public static string SerializeSnapshot(AgentSnapshot snapshot)
    {
        var json = JsonSerializer.Serialize(snapshot);
        if (Encoding.UTF8.GetByteCount(json) >= MaxLine) throw new InvalidDataException("Inventory too large");
        return json;
    }
    const PipeAccessRights ClientRights = PipeAccessRights.ReadData | PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes | PipeAccessRights.ReadExtendedAttributes | PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize;
    static NamedPipeServerStream CreateServicePipe()
    {
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null), ClientRights, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(ServicePipe, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 0, 0, security);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, uint processId);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);
    static void VerifySystemServer(NamedPipeClientStream pipe)
    {
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid)) throw new IOException("Server identity unavailable");
        var process = OpenProcess(0x1000, false, pid);
        if (process == IntPtr.Zero) throw new IOException("Server process unavailable");
        try
        {
            if (!OpenProcessToken(process, 0x0008, out var token)) throw new IOException("Server token unavailable");
            try
            {
                using var identity = new WindowsIdentity(token);
                if (identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true)
                    throw new IOException("Untrusted server identity");
            }
            finally { CloseHandle(token); }
        }
        finally { CloseHandle(process); }
    }
    public static async Task<AgentSnapshot> ReadSnapshotAsync(bool service = false)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        await using var pipe = service
            ? new NamedPipeClientStream(".", ServicePipe, ClientRights, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None)
            : new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        await pipe.ConnectAsync(deadline.Token);
        if (service) VerifySystemServer(pipe);
        var challenge = await ReadLineAsync(pipe, deadline.Token);
        if (challenge.Length != 64 || !challenge.All(Uri.IsHexDigit)) throw new InvalidDataException("Invalid challenge");
        await WriteLineAsync(pipe, JsonSerializer.Serialize(new Request(1, challenge, "inventory")), deadline.Token);
        var response = JsonSerializer.Deserialize<AgentSnapshot>(await ReadLineAsync(pipe, deadline.Token));
        if (response is null || response.Mode != "LAB_ONLY" || response.VpnState != "disconnected" || response.Adapters is null ||
            response.Adapters.Any(a => a is null || string.IsNullOrWhiteSpace(a.Name) || string.IsNullOrWhiteSpace(a.State)))
            throw new InvalidDataException("Invalid snapshot");
        return response;
    }
}
