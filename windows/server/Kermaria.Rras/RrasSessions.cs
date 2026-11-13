using System.Runtime.InteropServices;
using System.Buffers.Binary;
using System.Text;

namespace Kermaria.Rras;

// The level-0 API identifies neither SSTP nor a client certificate unambiguously.
public enum ObservedTunnel { Unknown }
public enum SessionReadStatus { Available, Unavailable }
public sealed record ReportedRrasSession(string UserName, string LogonDomain, ObservedTunnel Tunnel, uint Flags);
public sealed record SessionSnapshot(SessionReadStatus Status, IReadOnlyList<ReportedRrasSession> Sessions, uint? ErrorCode);
public interface IRrasSessionReader { SessionSnapshot Read(); }

/// <summary>RRAS enumeration is diagnostic only, never a Kermaria admission source.</summary>
public sealed class RrasSessionSource(IRrasSessionReader reader)
{
    public SessionSnapshot Read()
    {
        try
        {
            var result = reader.Read();
            if (result is null || result.Status != SessionReadStatus.Available || result.ErrorCode is not null || result.Sessions is null)
                return new(SessionReadStatus.Unavailable, Array.Empty<ReportedRrasSession>(), result?.ErrorCode);
            int count = result.Sessions.Count;
            if (count is < 0 or > 4096) return new(SessionReadStatus.Unavailable, Array.Empty<ReportedRrasSession>(), null);
            // Validate exactly the elements that will be published. Readers can
            // change during enumeration; never enumerate a second time to copy.
            var captured = new List<ReportedRrasSession>(count);
            foreach (var item in result.Sessions)
            {
                if (captured.Count >= count || !Connection0Decoder.ValidSession(item))
                    return new(SessionReadStatus.Unavailable, Array.Empty<ReportedRrasSession>(), null);
                captured.Add(item);
            }
            if (captured.Count != count || result.Sessions.Count != count)
                return new(SessionReadStatus.Unavailable, Array.Empty<ReportedRrasSession>(), null);
            return new(SessionReadStatus.Available, captured.AsReadOnly(), null);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not StackOverflowException)
        {
            return new(SessionReadStatus.Unavailable, Array.Empty<ReportedRrasSession>(), null);
        }
    }

    // No level-0 field proves the exact tunnel, certificate, or a principal/certificate binding.
    // In particular an IKE flag is also documented as ARAP, while PPP is not SSTP-specific.
    public RrasObservation? TryCreateObservation(ReportedRrasSession? session, RrasProtocol protocol) => null;
}

/// <summary>Enumerates only the local RRAS server via documented MprAdminConnectionEnum level 0.</summary>
public sealed class WindowsRrasSessionReader : IRrasSessionReader
{
    private const uint MaximumEntries = 4096;
    private const uint PreferredBytes = 4 * 1024 * 1024;

    public SessionSnapshot Read()
    {
        if (!OperatingSystem.IsWindows()) return Unavailable();
        IntPtr server = IntPtr.Zero;
        IntPtr buffer = IntPtr.Zero;
        try
        {
            uint error = Native.MprAdminServerConnect(null, out server);
            if (error != 0) return Unavailable(error);
            if (server == IntPtr.Zero) return Unavailable();
            uint resume = 0;
            error = Native.MprAdminConnectionEnum(server, 0, out buffer, PreferredBytes, out uint count, out uint total, ref resume);
            // Never publish a partial snapshot (including ERROR_MORE_DATA), or an inconsistent result.
            if (error != 0) return Unavailable(error);
            if (count > MaximumEntries || count != total || resume != 0 || (count > 0 && buffer == IntPtr.Zero)) return Unavailable();
            int size = Marshal.SizeOf<Native.Connection0>();
            var sessions = new List<ReportedRrasSession>((int)count);
            var handles = new HashSet<ulong>();
            for (int i = 0; i < count; i++)
            {
                var bytes = new byte[size];
                try
                {
                    Marshal.Copy(IntPtr.Add(buffer, checked(i * size)), bytes, 0, size);
                    if (!Connection0Decoder.TryAdd(bytes, IntPtr.Size, handles, sessions)) return Unavailable();
                }
                finally { Array.Clear(bytes); }
            }
            return new(SessionReadStatus.Available, sessions.AsReadOnly(), null);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or OverflowException or MarshalDirectiveException)
        {
            return Unavailable();
        }
        finally
        {
            if (buffer != IntPtr.Zero) Native.MprAdminBufferFree(buffer);
            if (server != IntPtr.Zero) Native.MprAdminServerDisconnect(server);
        }
    }

    private static SessionSnapshot Unavailable(uint? error = null) => new(SessionReadStatus.Unavailable, Array.Empty<ReportedRrasSession>(), error);

    private static class Native
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct Connection0
        {
            public IntPtr Connection, Interface;
            public uint Duration, InterfaceType, Flags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] public string InterfaceName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] public string UserName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 16)] public string LogonDomain;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 17)] public string RemoteComputer;
        }
        [DllImport("mprapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern uint MprAdminServerConnect(string? serverName, out IntPtr server);
        [DllImport("mprapi.dll", ExactSpelling = true)]
        internal static extern uint MprAdminConnectionEnum(IntPtr server, uint level, out IntPtr buffer, uint preferredBytes,
            out uint entriesRead, out uint totalEntries, ref uint resumeHandle);
        [DllImport("mprapi.dll", ExactSpelling = true)]
        internal static extern uint MprAdminBufferFree(IntPtr buffer);
        [DllImport("mprapi.dll", ExactSpelling = true)]
        internal static extern void MprAdminServerDisconnect(IntPtr server);
    }
}

// RAS_CONNECTION_0 has no size member. Its fixed UTF-16 fields must be
// terminated within the documented arrays; no name or flag authenticates a cert.
internal static class Connection0Decoder
{
    private static readonly Encoding Utf16 = new UnicodeEncoding(false, false, true);

    internal static bool ValidSession(ReportedRrasSession? session) => session is not null &&
        session.Tunnel == ObservedTunnel.Unknown && ValidText(session.UserName, 256) && ValidText(session.LogonDomain, 15);

    private static bool ValidText(string? value, int maximum) => value is not null && value.Length <= maximum &&
        !value.Any(c => char.IsControl(c) || char.IsSurrogate(c));

    // Handles are scoped to this enumeration only; they are never exposed as
    // identities or reused to authorize an operation.
    internal static bool TryAdd(ReadOnlySpan<byte> bytes, int pointerSize, HashSet<ulong> handles, List<ReportedRrasSession> sessions)
    {
        if (!TryDecode(bytes, pointerSize, out var session, out ulong handle) || !handles.Add(handle)) return false;
        sessions.Add(session!);
        return true;
    }

    internal static bool TryDecode(ReadOnlySpan<byte> bytes, int pointerSize, out ReportedRrasSession? session) =>
        TryDecode(bytes, pointerSize, out session, out _);

    internal static bool TryDecode(ReadOnlySpan<byte> bytes, int pointerSize, out ReportedRrasSession? session, out ulong handle)
    {
        session = null;
        handle = 0;
        if (pointerSize is not (4 or 8)) return false;
        int start = 2 * pointerSize + 12;
        int rawSize = start + 2 * (257 + 257 + 16 + 17);
        int expected = (rawSize + pointerSize - 1) / pointerSize * pointerSize;
        if (bytes.Length != expected) return false;
        ulong decodedHandle = pointerSize == 4 ? BinaryPrimitives.ReadUInt32LittleEndian(bytes) : BinaryPrimitives.ReadUInt64LittleEndian(bytes);
        if (decodedHandle == 0) return false;
        uint flags = BinaryPrimitives.ReadUInt32LittleEndian(bytes.Slice(2 * pointerSize + 8, 4));
        try
        {
            if (!ReadField(bytes, ref start, 257, out _) || !ReadField(bytes, ref start, 257, out string user) ||
                !ReadField(bytes, ref start, 16, out string domain) || !ReadField(bytes, ref start, 17, out _)) return false;
            var candidate = new ReportedRrasSession(user, domain, ObservedTunnel.Unknown, flags);
            if (!ValidSession(candidate)) return false;
            session = candidate;
            handle = decodedHandle;
            return true;
        }
        catch (DecoderFallbackException) { return false; }
    }

    private static bool ReadField(ReadOnlySpan<byte> bytes, ref int offset, int chars, out string value)
    {
        var field = bytes.Slice(offset, checked(chars * 2));
        offset += chars * 2;
        for (int i = 0; i < field.Length; i += 2)
        {
            if (field[i] != 0 || field[i + 1] != 0) continue;
            value = Utf16.GetString(field[..i]);
            return true;
        }
        value = string.Empty;
        return false;
    }
}
