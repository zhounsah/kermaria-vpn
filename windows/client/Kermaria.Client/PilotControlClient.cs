using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Kermaria.Client;

public sealed record PilotProfile(string Id, string DisplayName, string Organization, string Hub, uint Port, string ServerName, string Mac, string Readiness, ushort? TransportPort = null);
public sealed record PilotReply(string Result, string State, DateTimeOffset ObservedAtUtc, PilotProfile[] Profiles, Guid? SessionId, string? ErrorCode, string? ProfileId, string? Transport = null);

// The service owns all connection settings and authorization. This client only sends opaque IDs.
public static class PilotControlClient
{
    const int MaxRequestLine = 8192;
    const int MaxResponseLine = 32768;
    static readonly UTF8Encoding Utf8 = new(false, true);
    static readonly HashSet<string> States = new(StringComparer.Ordinal) { "Disconnected", "Connecting", "Connected", "Disconnecting", "Error", "Quarantine" };
    static readonly HashSet<string> Results = new(StringComparer.Ordinal) { "accepted", "denied", "conflict", "error" };
    static readonly HashSet<string> Readiness = new(StringComparer.Ordinal) { "ready", "unavailable", "expired", "invalid" };
    const PipeAccessRights Rights = PipeAccessRights.ReadData | PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes | PipeAccessRights.ReadExtendedAttributes | PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize;

    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool QueryServiceStatusEx(IntPtr service, int level,
        out ServiceStatusProcess status, int bufferSize, out int bytesNeeded);
    [DllImport("advapi32.dll", EntryPoint = "QueryServiceConfigW", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool QueryServiceConfig(IntPtr service, IntPtr buffer, int bufferSize, out int bytesNeeded);
    [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr handle);

    [StructLayout(LayoutKind.Sequential)]
    struct ServiceStatusProcess
    {
        public uint serviceType, currentState, controlsAccepted, win32ExitCode, serviceSpecificExitCode,
            checkPoint, waitHint, processId, serviceFlags;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ServiceConfig
    {
        public uint serviceType, startType, errorControl;
        public IntPtr binaryPath, loadOrderGroup;
        public uint tagId;
        public IntPtr dependencies, startName, displayName;
    }

    static void VerifySystemServer(NamedPipeClientStream pipe)
    {
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid)) throw new IOException("Server identity unavailable");
        // SCM status is queryable by an authorized standard user; SYSTEM's process token often is not.
        var manager = OpenSCManager(null, null, 0x0001); // SC_MANAGER_CONNECT
        if (manager == IntPtr.Zero) throw new IOException("Service manager unavailable");
        try
        {
            // L agent est enregistre sous plusieurs noms legitimes selon le
            // role : le nom canonique du tunnel, impose par le controle de SID
            // du pilote, ou le nom de laboratoire. Le nom n est qu une cle de
            // recherche ; la propriete verifiee reste la meme : un service
            // Kermaria, en processus propre, LocalSystem, dont le PID est
            // exactement celui qui sert la conduite.
            bool reachable = false;
            // Noms canoniques : Kermaria.ServiceProtocol.ServiceNames.Tunnel et le nom de laboratoire.
            foreach (string name in new[] { "KermariaVpnTunnel", "KermariaVpnLabAgent" })
            {
                var service = OpenService(manager, name, 0x0005); // SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS
                if (service == IntPtr.Zero) continue;
                reachable = true;
                try
                {
                    if (!QueryServiceStatusEx(service, 0, out var status, Marshal.SizeOf<ServiceStatusProcess>(), out var bytes) ||
                        bytes < Marshal.SizeOf<ServiceStatusProcess>() || status.currentState != 4 ||
                        status.serviceType != 0x10 || status.processId == 0 || status.processId != pid)
                        continue;
                    _ = QueryServiceConfig(service, IntPtr.Zero, 0, out var configBytes);
                    if (configBytes is <= 0 or > 4096) throw new IOException("Service configuration unavailable");
                    var buffer = Marshal.AllocHGlobal(configBytes);
                    try
                    {
                        if (!QueryServiceConfig(service, buffer, configBytes, out var written) || written > configBytes)
                            throw new IOException("Service configuration unavailable");
                        var config = Marshal.PtrToStructure<ServiceConfig>(buffer);
                        if (config.serviceType != 0x10 ||
                            !string.Equals(Marshal.PtrToStringUni(config.startName), "LocalSystem", StringComparison.OrdinalIgnoreCase))
                            throw new IOException("Untrusted service identity");
                        return;
                    }
                    finally { Marshal.FreeHGlobal(buffer); }
                }
                finally { CloseServiceHandle(service); }
            }
            throw new IOException(reachable ? "Untrusted server" : "Service unavailable");
        }
        finally { CloseServiceHandle(manager); }
    }

    internal static async Task<string> ReadLineAsync(Stream stream, CancellationToken ct)
    {
        var bytes = new List<byte>(); var one = new byte[1];
        while (bytes.Count < MaxResponseLine)
        {
            if (await stream.ReadAsync(one, ct) == 0) throw new EndOfStreamException();
            if (one[0] == 10) return Utf8.GetString(bytes.ToArray());
            bytes.Add(one[0]);
        }
        throw new InvalidDataException("Line too large");
    }

    static string Text(JsonElement obj, string name, int max = 256)
    {
        if (!obj.TryGetProperty(name, out var v) || v.ValueKind != JsonValueKind.String) throw new InvalidDataException("Missing field");
        var s = v.GetString();
        if (string.IsNullOrWhiteSpace(s) || s.Length > max || s.Any(char.IsControl)) throw new InvalidDataException("Invalid field");
        return s;
    }
    static void Unique(JsonElement obj)
    {
        if (obj.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Expected object");
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var p in obj.EnumerateObject()) if (!names.Add(p.Name)) throw new InvalidDataException("Duplicate field");
    }
    public static PilotReply ParseResponse(string json, Guid requestId, bool expectProfiles)
    {
        if (Utf8.GetByteCount(json) >= MaxResponseLine) throw new InvalidDataException("Response too large");
        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 8 });
        var root = doc.RootElement; Unique(root);
        if (!root.TryGetProperty("version", out var version) || version.ValueKind != JsonValueKind.Number || !version.TryGetInt32(out var v) || v != 1 ||
            !Guid.TryParse(Text(root, "requestId"), out var id) || id != requestId) throw new InvalidDataException("Invalid response identity");
        var result = Text(root, "result"); var state = Text(root, "state");
        if (!Results.Contains(result) || !States.Contains(state)) throw new InvalidDataException("Invalid response state");
        if (!DateTimeOffset.TryParse(Text(root, "observedAtUtc"), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out var observed) ||
            observed.Offset != TimeSpan.Zero || (DateTimeOffset.UtcNow - observed).Duration() > TimeSpan.FromSeconds(30)) throw new InvalidDataException("Stale response");
        Guid? session = null;
        if (root.TryGetProperty("sessionId", out var sid) && sid.ValueKind != JsonValueKind.Null)
        { if (sid.ValueKind != JsonValueKind.String || !Guid.TryParse(sid.GetString(), out var parsed) || parsed == Guid.Empty) throw new InvalidDataException("Invalid session"); session = parsed; }
        if (state is "Connecting" or "Connected" or "Disconnecting" && session is null) throw new InvalidDataException("Missing session");
        string? activeProfile = null;
        if (root.TryGetProperty("profileId", out var profileId) && profileId.ValueKind != JsonValueKind.Null)
        {
            activeProfile = Text(root, "profileId", 64);
            if (!activeProfile.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.')) throw new InvalidDataException("Invalid active profile");
        }
        if (state is "Connecting" or "Connected" or "Disconnecting" && activeProfile is null)
            throw new InvalidDataException("Missing active profile");
        var profiles = new List<PilotProfile>();
        if (expectProfiles && result == "accepted")
        {
            if (!root.TryGetProperty("profiles", out var items) || items.ValueKind != JsonValueKind.Array || items.GetArrayLength() > 8) throw new InvalidDataException("Invalid profiles");
            foreach (var item in items.EnumerateArray())
            {
                Unique(item);
                var readiness = Text(item, "readiness");
                // This is the hub's uint32 virtual port ID, not the UDP endpoint port.
                if (!Readiness.Contains(readiness) || !item.TryGetProperty("port", out var p) || p.ValueKind != JsonValueKind.Number || !p.TryGetUInt32(out var port) || port == 0) throw new InvalidDataException("Invalid profile");
                ushort? transportPort = null;
                if (item.TryGetProperty("transportPort", out var endpoint) && endpoint.ValueKind != JsonValueKind.Null)
                {
                    if (endpoint.ValueKind != JsonValueKind.Number || !endpoint.TryGetUInt16(out var number) || number == 0)
                        throw new InvalidDataException("Invalid transport endpoint port");
                    transportPort = number;
                }
                profiles.Add(new(Text(item, "id", 128), Text(item, "displayName"), Text(item, "organization"), Text(item, "hub"), port, Text(item, "serverName"), Text(item, "mac"), readiness, transportPort));
            }
            if (profiles.Select(p => p.Id).Distinct(StringComparer.Ordinal).Count() != profiles.Count) throw new InvalidDataException("Duplicate profiles");
        }
        string? error = null;
        if (root.TryGetProperty("errorCode", out var err) && err.ValueKind != JsonValueKind.Null) error = Text(root, "errorCode");
        string? transport=null;
        if(root.TryGetProperty("transport",out var transportValue)&&transportValue.ValueKind!=JsonValueKind.Null){
            transport=Text(root,"transport",16);
            if(state!="Connected"||transport is not ("quic_udp" or "tls_tcp"))throw new InvalidDataException("Invalid observed transport");
        }
        return new(result, state, observed, profiles.ToArray(), session, error, activeProfile,transport);
    }

    public static async Task<PilotReply> SendAsync(string operation, string? profileId = null, Guid? commandId = null, Guid? sessionId = null)
    {
        if (operation is not ("list" or "status" or "connect" or "disconnect")) throw new ArgumentException("Invalid operation");
        if (operation is "list" or "status" && (commandId is not null || sessionId is not null)) throw new ArgumentException("Invalid command");
        if (operation == "connect" && (string.IsNullOrWhiteSpace(profileId) || commandId is null || sessionId is not null)) throw new ArgumentException("Invalid connect");
        if (operation == "disconnect" && (string.IsNullOrWhiteSpace(profileId) || commandId is null || sessionId is null)) throw new ArgumentException("Invalid disconnect");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await using var pipe = new NamedPipeClientStream(".", "KermariaVpnLabPilotV1", Rights, PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation, HandleInheritability.None);
        await pipe.ConnectAsync(deadline.Token);
        VerifySystemServer(pipe);
        var challenge = await ReadLineAsync(pipe, deadline.Token);
        if (challenge.Length != 64 || !challenge.All(Uri.IsHexDigit)) throw new InvalidDataException("Invalid challenge");
        var requestId = Guid.NewGuid();
        var json = JsonSerializer.Serialize(new { version = 1, challenge, requestId, operation, profileId, commandId, sessionId });
        var data = Utf8.GetBytes(json + "\n");
        if (data.Length > MaxRequestLine) throw new InvalidDataException("Request too large");
        await pipe.WriteAsync(data, deadline.Token);
        return ParseResponse(await ReadLineAsync(pipe, deadline.Token), requestId, operation == "list");
    }
}
