using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Kermaria.NativeGateway.Policy;

/// <summary>IPsec2 state of a socket/peer pair. This is diagnostic only.</summary>
public sealed record SocketIpsec2Observation(int Error, bool Secured, bool Encrypted,
    ulong? MainModeSaId, ulong? QuickModeSaId, uint? NegotiationError, Guid? LookupContext);

internal static class SocketIpsec2
{
    private const uint Ipsec2 = 2;
    private const uint QueryMainAndQuickMode = 3;

    // mstcpip.h SOCKET_SECURITY_QUERY_TEMPLATE_IPSEC2, Win64. The
    // SOCKADDR_STORAGE starts on an eight-byte boundary and is 128 bytes.
    [StructLayout(LayoutKind.Explicit, Size = 152)]
    internal struct Query
    {
        [FieldOffset(0)] internal uint Protocol;
        [FieldOffset(8)] internal ushort AddressFamily;
        [FieldOffset(10)] internal ushort Port;
        [FieldOffset(12)] internal uint Address;
        [FieldOffset(144)] internal uint FieldMask;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Result
    {
        internal uint Protocol, Flags;
        internal ulong ApplicationToken, MachineToken, MainMode, QuickMode;
        internal uint NegotiationError;
        internal Guid LookupContext;
    }

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern int WSAQuerySocketSecurity(SafeSocketHandle socket, in Query settings, uint length,
        out Result result, ref uint resultLength, IntPtr overlapped, IntPtr completion);
    [DllImport("ws2_32.dll", ExactSpelling = true)]
    private static extern int WSAGetLastError();

    internal static SocketIpsec2Observation Read(Socket socket)
    {
        if (socket.RemoteEndPoint is not IPEndPoint peer || peer.AddressFamily != AddressFamily.InterNetwork || peer.Port == 0)
            return Empty(10022);
        var query = new Query
        {
            Protocol = Ipsec2,
            AddressFamily = (ushort)AddressFamily.InterNetwork,
            Port = System.Buffers.Binary.BinaryPrimitives.ReverseEndianness((ushort)peer.Port),
            Address = BitConverter.ToUInt32(peer.Address.GetAddressBytes()),
            // No peer token handle is requested. Flags remains zero; this does not change policy.
            FieldMask = QueryMainAndQuickMode
        };
        uint bytes = (uint)Marshal.SizeOf<Result>();
        try
        {
            if (WSAQuerySocketSecurity(socket.SafeHandle, query, (uint)Marshal.SizeOf<Query>(),
                out var result, ref bytes, IntPtr.Zero, IntPtr.Zero) != 0)
                return Empty(WSAGetLastError());
            return Interpret(result, bytes);
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException)
        {
            return Empty(10045);
        }
    }

    internal static SocketIpsec2Observation Interpret(Result result, uint bytes)
    {
        if (bytes != Marshal.SizeOf<Result>() || result.Protocol != Ipsec2)
            return Empty(10022);
        if (result.ApplicationToken != 0 || result.MachineToken != 0)
        {
            if (result.ApplicationToken != 0)
                new SafeAccessTokenHandle(unchecked((nint)result.ApplicationToken)).Dispose();
            if (result.MachineToken != 0 && result.MachineToken != result.ApplicationToken)
                new SafeAccessTokenHandle(unchecked((nint)result.MachineToken)).Dispose();
            return Empty(10022);
        }
        return new(0, (result.Flags & 1) != 0, (result.Flags & 2) != 0,
            result.MainMode == 0 ? null : result.MainMode, result.QuickMode == 0 ? null : result.QuickMode,
            result.NegotiationError, result.LookupContext == Guid.Empty ? null : result.LookupContext);
    }

    private static SocketIpsec2Observation Empty(int error) => new(error, false, false, null, null, null, null);
}
