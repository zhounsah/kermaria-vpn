using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Rras;

namespace Kermaria.Rras;

// Diagnostic projection only; no certificate, principal or admission is established.
public enum RrasProjectionProtocol { Unknown, Ikev2 }
public sealed record ReportedRrasProjection(RrasProjectionProtocol Protocol, byte RawProjectionType, uint RawFlags)
{
    // All fields come from the SAME RAS_CONNECTION_EX, never a join by name/port.
    public Guid SessionId { get; init; }
    public RrasReportedIdentity? Identity { get; init; }
    // Nullable so a missing field in an old/caller snapshot never becomes NORMAL (0).
    public uint? RawQuarantineState { get; init; }
}
public sealed record ProjectionSnapshot(SessionReadStatus Status, IReadOnlyList<ReportedRrasProjection> Sessions, uint? ErrorCode);

public sealed class WindowsRrasProjectionReader
{
    private const uint PreferredBytes = 4 * 1024 * 1024;
    private static ProjectionSnapshot Unavailable(uint? error = null) => new(SessionReadStatus.Unavailable, Array.Empty<ReportedRrasProjection>(), error);

    public ProjectionSnapshot Read() => OperatingSystem.IsWindowsVersionAtLeast(6, 1) ? ReadWindows() : Unavailable();

    [SupportedOSPlatform("windows6.1")]
    private static unsafe ProjectionSnapshot ReadWindows()
    {
        nint server = 0;
        RAS_CONNECTION_EX* buffer = null;
        try
        {
            uint error = PInvoke.MprAdminServerConnect(default(PWSTR), &server);
            if (error != 0) return Unavailable(error);
            if (server == 0) return Unavailable();
            var header = ProjectionDecoder.Header();
            uint count = 0, total = 0;
            // The documented first call uses a null resume handle; do not accept partial pages.
            error = PInvoke.MprAdminConnectionEnumEx(server, &header, PreferredBytes, &count, &total, &buffer, null);
            if (error != 0) return Unavailable(error);
            if (!ProjectionDecoder.ValidPage(error, count, total, buffer != null)) return Unavailable();
            var sessions = new List<ReportedRrasProjection>((int)count);
            var handles = new HashSet<nint>();
            var guids = new HashSet<Guid>();
            for (int i = 0; i < count; i++)
                if (!ProjectionDecoder.TryAdd(buffer[i], handles, guids, sessions)) return Unavailable();
            return new(SessionReadStatus.Available, sessions.AsReadOnly(), null);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or OverflowException or MarshalDirectiveException)
        { return Unavailable(); }
        finally
        {
            if (buffer != null) PInvoke.MprAdminBufferFree(buffer);
            if (server != 0) PInvoke.MprAdminServerDisconnect(server);
        }
    }
}

internal static class ProjectionDecoder
{
    internal static bool ValidPage(uint error, uint count, uint total, bool bufferPresent) =>
        error == 0 && count <= 4096 && count == total && (count == 0 || bufferPresent);

    internal static MPRAPI_OBJECT_HEADER Header() => new() {
        revision = (byte)PInvoke.MPRAPI_RAS_CONNECTION_OBJECT_REVISION_1,
        type = (byte)MPRAPI_OBJECT_TYPE.MPRAPI_OBJECT_TYPE_RAS_CONNECTION_OBJECT,
        size = checked((ushort)Marshal.SizeOf<RAS_CONNECTION_EX>())
    };

    internal static bool TryAdd(RAS_CONNECTION_EX item, HashSet<nint> handles, HashSet<Guid> guids, List<ReportedRrasProjection> sessions)
    {
        var expected = Header();
        nint handle = item.hConnection;
        if (item.Header.revision != expected.revision || item.Header.type != expected.type || item.Header.size != expected.size ||
            handle == 0 || handle == -1 || item.guid == Guid.Empty || handles.Contains(handle) || guids.Contains(item.guid)) return false;
        if (!TextValid(item.wszInterfaceName.AsSpan()) || !TextValid(item.wszUserName.AsSpan()) ||
            !TextValid(item.wszLogonDomain.AsSpan()) || !TextValid(item.wszRemoteComputer.AsSpan()) ||
            !TextValid(item.wszRemoteEndpointAddress.AsSpan()) || !TextValid(item.wszLocalEndpointAddress.AsSpan())) return false;
        byte tag = item.ProjectionInfo.projectionInfoType;
        uint flags = (uint)item.dwConnectionFlags;
        // Only the documented connection flags are understood. In particular,
        // an unknown future bit must not silently strengthen a classification.
        // PPP cannot prove SSTP; its coexistence with IKE is ambiguous.
        var protocol = Classify(tag, flags);
        string user = Text(item.wszUserName.AsSpan());
        string domain = Text(item.wszLogonDomain.AsSpan());
        handles.Add(handle); guids.Add(item.guid);
        sessions.Add(new(protocol, tag, flags) {
            SessionId = item.guid,
            Identity = user.Length != 0 && domain.Length != 0 ? new(user, domain) : null,
            RawQuarantineState = (uint)item.rasQuarState
        });
        return true;
    }
    internal static RrasProjectionProtocol Classify(byte tag, uint flags)
    {
        const uint documentedFlags = 0x01 | 0x02 | 0x08 | 0x10 | 0x20;
        return tag == PInvoke.MPRAPI_IKEV2_PROJECTION_INFO_TYPE &&
            (flags & ~documentedFlags) == 0 && (flags & 0x01) == 0 && (flags & 0x10) != 0
            ? RrasProjectionProtocol.Ikev2 : RrasProjectionProtocol.Unknown;
    }
    internal static string? TextOrNull(ReadOnlySpan<char> text) => TextValid(text) ? Text(text) : null;
    private static string Text(ReadOnlySpan<char> text) => text[..text.IndexOf('\0')].ToString();
    private static bool TextValid(ReadOnlySpan<char> text)
    {
        int end = text.IndexOf('\0');
        if (end < 0) return false;
        foreach (char c in text[..end]) if (char.IsControl(c) || char.IsSurrogate(c)) return false;
        return true;
    }
}
