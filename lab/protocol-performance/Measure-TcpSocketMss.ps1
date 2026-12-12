# Single IPv4 TCP socket diagnostic on a dedicated, already authorized lab tuple.
[CmdletBinding(DefaultParameterSetName='Clamped')]
param(
    [Parameter(Mandatory)][ValidateSet('Send','Receive')][string]$Role,
    [Parameter(Mandatory)][string]$BindAddress,
    [Parameter(Mandatory)][string]$PeerAddress,
    [Parameter(Mandatory)][ValidateRange(1,2147483647)][int]$InterfaceIndex,
    [Parameter(Mandatory)][ValidateRange(1024,65535)][int]$Port,
    [ValidateRange(3,120)][int]$Seconds = 60,
    [Parameter(ParameterSetName='Clamped')][ValidateRange(576,1500)][int]$SocketMtu = 1240,
    [Parameter(ParameterSetName='Unclamped', Mandatory)][switch]$Unclamped
)
$ErrorActionPreference = 'Stop'
function Read-DiagnosticRoute {
    $items = @(Find-NetRoute -LocalIPAddress $BindAddress -RemoteIPAddress $PeerAddress)
    $route = @($items | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetRoute' })
    $source = @($items | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetIPAddress' })
    if ($source.Count -ne 1 -or $route.Count -ne 1 -or $source[0].IPAddress -ne $BindAddress -or
        $source[0].InterfaceIndex -ne $InterfaceIndex -or $route[0].InterfaceIndex -ne $InterfaceIndex -or
        $source[0].AddressState -ne 'Preferred') {
        throw 'The route does not use the requested source and interface.'
    }
    $link = Get-NetIPInterface -InterfaceIndex $InterfaceIndex -AddressFamily IPv4
    [pscustomobject]@{ index=$InterfaceIndex; mtu=[long]$link.NlMtu; prefix=$route[0].DestinationPrefix; nextHop=$route[0].NextHop }
}
function Read-Ipv4([string]$Literal) {
    $parsed = [Net.IPAddress]::None
    if (-not [Net.IPAddress]::TryParse($Literal, [ref]$parsed) -or
        $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
        $parsed.ToString() -cne $Literal) {
        throw 'An IPv4 literal is required.'
    }
    $first = $parsed.GetAddressBytes()[0]
    if ($first -eq 0 -or $first -ge 224) { throw 'An IPv4 unicast address is required.' }
    $parsed
}
$local = Read-Ipv4 $BindAddress
$remote = Read-Ipv4 $PeerAddress
if ([Net.IPAddress]::IsLoopback($local) -ne [Net.IPAddress]::IsLoopback($remote)) {
    throw 'The peers must share either an authorized lab path or an IPv4 loopback path.'
}
$before = Read-DiagnosticRoute
$source = @'
using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

public static class VpnSocketMssDiagnostic
{
    // Windows SDK ws2ipdef.h and mstcpip.h.
    private const SocketOptionName IpUserMtu = (SocketOptionName)76;
    private const SocketOptionName IpMtu = (SocketOptionName)73;
    private const uint SioTcpInfo = 0xd8000027;

    [StructLayout(LayoutKind.Sequential)]
    private struct TcpInfoV0
    {
        public uint State;
        public uint Mss;
        public ulong ConnectionTimeMs;
        public byte TimestampsEnabled;
        public uint RttUs;
        public uint MinRttUs;
        public uint BytesInFlight;
        public uint Cwnd;
        public uint SndWnd;
        public uint RcvWnd;
        public uint RcvBuf;
        public ulong BytesOut;
        public ulong BytesIn;
        public uint BytesReordered;
        public uint BytesRetrans;
        public uint FastRetrans;
        public uint DupAcksIn;
        public uint TimeoutEpisodes;
        public byte SynRetrans;
    }

    [DllImport("Ws2_32.dll", ExactSpelling = true)]
    private static extern int WSAIoctl(IntPtr socket, uint code, ref uint version, uint versionSize,
        out TcpInfoV0 info, uint infoLength, out uint received, IntPtr overlapped, IntPtr completion);
    [DllImport("Ws2_32.dll", ExactSpelling = true)]
    private static extern int WSAGetLastError();

    private static TcpInfoV0 ReadTcpInfo(Socket socket)
    {
        uint version = 0, received;
        TcpInfoV0 info;
        uint infoLength = (uint)Marshal.SizeOf(typeof(TcpInfoV0));
        if (WSAIoctl(socket.Handle, SioTcpInfo, ref version, 4, out info, infoLength,
            out received, IntPtr.Zero, IntPtr.Zero) != 0)
            throw new SocketException(WSAGetLastError());
        if (received != infoLength) throw new InvalidDataException("TCP_INFO_v0 is incomplete.");
        return info;
    }

    private static void Configure(Socket socket)
    {
        socket.ReceiveTimeout = 15000;
        socket.SendTimeout = 15000;
    }

    private static void SendAll(Socket socket, byte[] bytes)
    {
        for (int offset = 0; offset < bytes.Length;)
        {
            int sent = socket.Send(bytes, offset, bytes.Length - offset, SocketFlags.None);
            if (sent == 0) throw new IOException("Incomplete TCP send.");
            offset += sent;
        }
    }

    private static byte[] ReceiveAll(Socket socket, int length)
    {
        var bytes = new byte[length];
        for (int offset = 0; offset < length;)
        {
            int received = socket.Receive(bytes, offset, length - offset, SocketFlags.None);
            if (received == 0) throw new EndOfStreamException();
            offset += received;
        }
        return bytes;
    }

    public static object Send(IPAddress local, IPAddress peer, int port, int seconds, int? mtu)
    {
        using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
        {
            Configure(socket);
            socket.Bind(new IPEndPoint(local, 0));
            var connecting = socket.BeginConnect(peer, port, null, null);
            using (var signal = connecting.AsyncWaitHandle)
            {
                if (!signal.WaitOne(TimeSpan.FromSeconds(5))) throw new TimeoutException("TCP connect timed out.");
                socket.EndConnect(connecting);
            }
            uint before = ReadTcpInfo(socket).Mss;
            if (mtu.HasValue) socket.SetSocketOption(SocketOptionLevel.IP, IpUserMtu, mtu.Value);
            int effective = (int)socket.GetSocketOption(SocketOptionLevel.IP, IpMtu);
            var startInfo = ReadTcpInfo(socket);
            if (mtu.HasValue)
            {
                int configured = (int)socket.GetSocketOption(SocketOptionLevel.IP, IpUserMtu);
                if (configured != mtu.Value || effective != mtu.Value ||
                    startInfo.Mss != mtu.Value - 40 || startInfo.Mss >= before)
                    throw new InvalidDataException("A reduced, effective TCP MSS was not observed.");
            }
            else if (startInfo.Mss != before)
                throw new InvalidDataException("The effective TCP MSS changed before the control transfer.");
            byte[] data = new byte[131072];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(data);
            DateTime started = DateTime.UtcNow;
            var timer = Stopwatch.StartNew();
            long sent = 0;
            do
            {
                SendAll(socket, data);
                sent += data.Length;
            } while (timer.Elapsed.TotalSeconds < seconds);
            socket.Shutdown(SocketShutdown.Send);
            byte[] result = ReceiveAll(socket, 16);
            // Read after the peer confirms delivery so the final data and retransmissions are included.
            var endInfo = ReadTcpInfo(socket);
            if (endInfo.Mss != startInfo.Mss)
                throw new InvalidDataException("The effective TCP MSS changed during the transfer.");
            if (endInfo.BytesRetrans < startInfo.BytesRetrans ||
                endInfo.DupAcksIn < startInfo.DupAcksIn ||
                endInfo.TimeoutEpisodes < startInfo.TimeoutEpisodes)
                throw new InvalidDataException("A TCP counter decreased during the transfer.");
            long received = BitConverter.ToInt64(result, 0);
            double duration = BitConverter.ToDouble(result, 8);
            if (sent != received || duration < seconds * 0.9)
                throw new InvalidDataException("The peer receipt does not match the data window.");
            return new { startedUtc = started.ToString("O"), endedUtc = DateTime.UtcNow.ToString("O"), requestedSocketMtu = mtu,
                effectiveSocketMtu = effective, mssBefore = before, mssDuring = startInfo.Mss, mssAfter = endInfo.Mss,
                senderPort = ((IPEndPoint)socket.LocalEndPoint).Port, receiverPort = port,
                retransmittedBytes = endInfo.BytesRetrans - startInfo.BytesRetrans,
                duplicateAcks = endInfo.DupAcksIn - startInfo.DupAcksIn,
                retransmissionTimeoutEpisodes = endInfo.TimeoutEpisodes - startInfo.TimeoutEpisodes,
                sentBytes = sent, receivedBytes = received, receiverSeconds = duration,
                receiverMbps = received * 8.0 / duration / 1000000.0 };
        }
    }

    public static object Receive(IPAddress local, IPAddress peer, int port, int maxSeconds)
    {
        var listener = new TcpListener(local, port);
        try
        {
            listener.Start(1);
            if (!listener.Server.Poll(30000000, SelectMode.SelectRead))
                throw new TimeoutException("The lab TCP peer did not connect.");
            using (Socket socket = listener.AcceptSocket())
            {
                Configure(socket);
                var remote = (IPEndPoint)socket.RemoteEndPoint;
                if (!remote.Address.Equals(peer))
                    throw new InvalidDataException("Unexpected lab TCP peer.");
                var data = new byte[131072];
                int n = socket.Receive(data);
                if (n == 0) throw new EndOfStreamException();
                var timer = Stopwatch.StartNew();
                DateTime started = DateTime.UtcNow;
                long bytes = n;
                while ((n = socket.Receive(data)) > 0)
                {
                    if (timer.Elapsed.TotalSeconds > maxSeconds + 20)
                        throw new TimeoutException("The diagnostic receive window exceeded its bound.");
                    bytes += n;
                }
                double duration = timer.Elapsed.TotalSeconds;
                var result = new byte[16];
                Buffer.BlockCopy(BitConverter.GetBytes(bytes), 0, result, 0, 8);
                Buffer.BlockCopy(BitConverter.GetBytes(duration), 0, result, 8, 8);
                SendAll(socket, result);
                return new { startedUtc = started.ToString("O"), endedUtc = DateTime.UtcNow.ToString("O"), receivedBytes = bytes,
                    senderPort = remote.Port, receiverPort = port,
                    receiverSeconds = duration, receiverMbps = bytes * 8.0 / duration / 1000000.0 };
            }
        }
        finally
        {
            listener.Stop();
        }
    }
}
'@
Add-Type -TypeDefinition $source
$measurement = if ($Role -eq 'Send') {
    $requestedMtu = if (-not $Unclamped) { $SocketMtu }
    [VpnSocketMssDiagnostic]::Send($local, $remote, $Port, $Seconds, $requestedMtu)
} else {
    [VpnSocketMssDiagnostic]::Receive($local, $remote, $Port, $Seconds)
}
$after = Read-DiagnosticRoute
if ($before.mtu -ne $after.mtu -or $before.prefix -ne $after.prefix -or $before.nextHop -ne $after.nextHop) {
    throw 'The route or interface MTU changed during the diagnostic.'
}
[ordered]@{role=$Role; route=$after; tcp=$measurement} | ConvertTo-Json -Depth 4
