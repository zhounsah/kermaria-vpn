using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Kermaria.Client;

public sealed record PilotProfile(string Id, string DisplayName, string Organization, string Hub, int Port, string ServerName, string Mac, string Readiness);
public sealed record PilotReply(string Result, string State, DateTimeOffset ObservedAtUtc, PilotProfile[] Profiles, Guid? SessionId, string? ErrorCode, string? ProfileId);

// The service owns all connection settings and authorization. This client only sends opaque IDs.
public static class PilotControlClient
{
    const int MaxLine = 8192;
    static readonly UTF8Encoding Utf8 = new(false, true);
    static readonly HashSet<string> States = new(StringComparer.Ordinal) { "Disconnected", "Connecting", "Connected", "Disconnecting", "Error", "Quarantine" };
    static readonly HashSet<string> Results = new(StringComparer.Ordinal) { "accepted", "denied", "conflict", "error" };
    static readonly HashSet<string> Readiness = new(StringComparer.Ordinal) { "ready", "unavailable", "expired", "invalid" };
    const PipeAccessRights Rights = PipeAccessRights.ReadData | PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes | PipeAccessRights.ReadExtendedAttributes | PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize;

    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);

    static void VerifySystemServer(NamedPipeClientStream pipe)
    {
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid)) throw new IOException("Server identity unavailable");
        var process = OpenProcess(0x1000, false, pid);
        if (process == IntPtr.Zero) throw new IOException("Server process unavailable");
        try
        {
            if (!OpenProcessToken(process, 8, out var token)) throw new IOException("Server token unavailable");
            try { using var identity = new WindowsIdentity(token); if (identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true) throw new IOException("Untrusted server"); }
            finally { CloseHandle(token); }
        }
        finally { CloseHandle(process); }
    }

    static async Task<string> ReadLineAsync(Stream stream, CancellationToken ct)
    {
        var bytes = new List<byte>(); var one = new byte[1];
        while (bytes.Count < MaxLine)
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
        if (Utf8.GetByteCount(json) >= MaxLine) throw new InvalidDataException("Response too large");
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
                if (!Readiness.Contains(readiness) || !item.TryGetProperty("port", out var p) || p.ValueKind != JsonValueKind.Number || !p.TryGetInt32(out var port) || port is < 1 or > 65535) throw new InvalidDataException("Invalid profile");
                profiles.Add(new(Text(item, "id", 128), Text(item, "displayName"), Text(item, "organization"), Text(item, "hub"), port, Text(item, "serverName"), Text(item, "mac"), readiness));
            }
            if (profiles.Select(p => p.Id).Distinct(StringComparer.Ordinal).Count() != profiles.Count) throw new InvalidDataException("Duplicate profiles");
        }
        string? error = null;
        if (root.TryGetProperty("errorCode", out var err) && err.ValueKind != JsonValueKind.Null) error = Text(root, "errorCode");
        return new(result, state, observed, profiles.ToArray(), session, error, activeProfile);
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
        if (data.Length > MaxLine) throw new InvalidDataException("Request too large");
        await pipe.WriteAsync(data, deadline.Token);
        return ParseResponse(await ReadLineAsync(pipe, deadline.Token), requestId, operation == "list");
    }
}
