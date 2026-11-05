using System.Runtime.InteropServices;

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
            if (result is null || result.Status != SessionReadStatus.Available || result.Sessions is null ||
                result.Sessions.Any(x => x is null || x.Tunnel != ObservedTunnel.Unknown || x.UserName is null || x.LogonDomain is null))
                return new(SessionReadStatus.Unavailable, Array.Empty<ReportedRrasSession>(), result?.ErrorCode);
            return new(SessionReadStatus.Available, Array.AsReadOnly(result.Sessions.ToArray()), null);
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
            for (int i = 0; i < count; i++)
            {
                var item = Marshal.PtrToStructure<Native.Connection0>(IntPtr.Add(buffer, checked(i * size)));
                if (item.Connection == IntPtr.Zero || item.UserName is null || item.LogonDomain is null) return Unavailable();
                sessions.Add(new(item.UserName, item.LogonDomain, ObservedTunnel.Unknown, item.Flags));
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
