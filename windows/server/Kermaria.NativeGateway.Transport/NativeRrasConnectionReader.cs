using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Kermaria.Rras;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Rras;
using Windows.Win32.NetworkManagement.IpHelper;
using Windows.Win32.NetworkManagement.Ndis;

namespace Kermaria.NativeGateway.Transport;

/// <summary>Native fields from the same row. Subinterface index is NOT a NET_IFINDEX or NET_LUID.</summary>
public sealed record NativeRrasProjectionDetails(Guid SessionId, string InterfaceName, ulong Ipv4SubInterfaceIndex,
    IPAddress? ClientAddress, IPAddress? ServerAddress, byte ProjectionType, uint NegotiationError,
    RrasInterfaceIdentity? ResolvedInterface, string CoordinatesStatus)
{
    public long RrasInterfaceHandle { get; init; }
    public string? TransportRemoteEndpoint { get; init; }
    public string? TransportLocalEndpoint { get; init; }
    public uint AuthenticationProtocol { get; init; }
    public uint EncryptionMethod { get; init; }
    public uint ConnectionDurationSeconds { get; init; }
    public RrasNativePortEvidence? NativePort { get; init; }
    public uint? PppLocalAuthenticationProtocol { get; init; }
    public uint? PppLocalAuthenticationData { get; init; }
    public uint? PppRemoteAuthenticationProtocol { get; init; }
    public uint? PppRemoteAuthenticationData { get; init; }
    public uint? PppLcpError { get; init; }
}

/// <summary>Local, read-only EnumEx/IP Helper collector; generated SDK interop, no handwritten layouts.</summary>
public sealed class NativeRrasConnectionReader
{
    private static RrasCoordinatesSnapshot Failure(string reason, uint? error = null) => new(
        new(SessionReadStatus.Unavailable, [], error), [], DateTimeOffset.UtcNow) { ReadFailure = reason };

    public RrasCoordinatesSnapshot Read() => OperatingSystem.IsWindowsVersionAtLeast(6, 1) && RuntimeInformation.ProcessArchitecture == Architecture.X64
        ? ReadWindows() : Failure("WindowsX64Required");

    [SupportedOSPlatform("windows6.1")]
    private static unsafe RrasCoordinatesSnapshot ReadWindows()
    {
        nint server = 0;
        try
        {
            uint error = PInvoke.MprAdminServerConnect(default(PWSTR), &server);
            if (error != 0 || server == 0) return Failure("ServerConnect", error == 0 ? null : error);
            var start = System.Diagnostics.Stopwatch.StartNew();
            var before = Capture(server);
            if (before.ReadFailure is not null) return before;
            var after = Capture(server);
            if (after.ReadFailure is not null) return after;
            if (start.Elapsed >= TimeSpan.FromSeconds(5)) return Failure("ReadDeadline");
            // Two captures detect observed changes, not handle reuse between calls or an atomic snapshot.
            if (!before.Projection.Sessions.OrderBy(r => r.SessionId).SequenceEqual(after.Projection.Sessions.OrderBy(r => r.SessionId)) ||
                !before.NativeDetails.OrderBy(r => r.SessionId).Select(r => r with { ConnectionDurationSeconds = 0 }).SequenceEqual(
                    after.NativeDetails.OrderBy(r => r.SessionId).Select(r => r with { ConnectionDurationSeconds = 0 })))
                return Failure("SnapshotChanged");
            return after;
        }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or OverflowException or MarshalDirectiveException)
        { return Failure(e.GetType().Name); }
        finally { if (server != 0) PInvoke.MprAdminServerDisconnect(server); }
    }

    [SupportedOSPlatform("windows6.1")]
    private static unsafe RrasCoordinatesSnapshot Capture(nint server)
    {
        RAS_CONNECTION_EX* buffer = null;
        try
        {
            var header = Header();
            uint count = 0, total = 0;
            uint error = PInvoke.MprAdminConnectionEnumEx(server, &header, 4 * 1024 * 1024, &count, &total, &buffer, null);
            if (error != 0 || count != total || count > 4096 || (count != 0 && buffer == null)) return Failure("IncompletePage", error == 0 ? null : error);
            var projections = new List<ReportedRrasProjection>();
            var coordinates = new List<RrasConnectionCoordinates>();
            var details = new List<NativeRrasProjectionDetails>();
            var handles = new HashSet<nint>();
            var ids = new HashSet<Guid>();
            for (int i = 0; i < count; i++)
            {
                var row = buffer[i];
                if (!ValidRow(row, handles, ids)) return Failure("InvalidNativeRow");
                string user = Text(row.wszUserName.AsSpan())!;
                string domain = Text(row.wszLogonDomain.AsSpan())!;
                uint flags = (uint)row.dwConnectionFlags;
                byte tag = row.ProjectionInfo.projectionInfoType;
                bool ike = tag == PInvoke.MPRAPI_IKEV2_PROJECTION_INFO_TYPE && (flags & ~0x3bu) == 0 && (flags & 0x11) == 0x10;
                projections.Add(new(ike ? RrasProjectionProtocol.Ikev2 : RrasProjectionProtocol.Unknown, tag, flags)
                {
                    SessionId = row.guid, Identity = user.Length == 0 || domain.Length == 0 ? null : new(user, domain),
                    RawQuarantineState = (uint)row.rasQuarState
                });
                var detail = DecodeProjection(row, ResolveInterface);
                if (tag == PInvoke.MPRAPI_PPP_PROJECTION_INFO_TYPE) detail = detail with { NativePort = ReadSinglePort(server, row.hConnection) };
                if (detail.CoordinatesStatus == "InvalidProjectionText") return Failure("InvalidProjectionText");
                if (ike && detail.CoordinatesStatus == "CapturedAliasCorrelation")
                    coordinates.Add(new(row.guid, detail.ResolvedInterface!, detail.ClientAddress!, detail.ServerAddress!, RrasTransportProtocol.Ikev2));
                details.Add(detail);
            }
            return new(new(SessionReadStatus.Available, projections.AsReadOnly(), null), coordinates.AsReadOnly(), DateTimeOffset.UtcNow)
            { NativeDetails = details.AsReadOnly() };
        }
        finally { if (buffer != null) PInvoke.MprAdminBufferFree(buffer); }
    }

    [SupportedOSPlatform("windows6.1")]
    private static unsafe RrasNativePortEvidence? ReadSinglePort(nint server, HANDLE connection)
    {
        byte* buffer = null;
        try
        {
            uint count = 0, total = 0, resume = 0;
            uint error = PInvoke.MprAdminPortEnum(server, 0, connection, &buffer, 1024 * 1024, &count, &total, &resume);
            if (error != 0 || count != 1 || total != 1 || buffer == null) return null;
            var p = *(RAS_PORT_0*)buffer;
            string? device = Text(p.wszDeviceName.AsSpan()), type = Text(p.wszDeviceType.AsSpan()), media = Text(p.wszMediaName.AsSpan());
            if ((nint)p.hConnection != (nint)connection || (nint)p.hPort == 0 || (nint)p.hPort == -1 || device is null || type is null || media is null) return null;
            return new((long)(nint)p.hConnection, (long)(nint)p.hPort, (uint)p.dwPortCondition, type, media, device);
        }
        finally { if (buffer != null) PInvoke.MprAdminBufferFree(buffer); }
    }

    internal static NativeRrasProjectionDetails DecodeProjection(RAS_CONNECTION_EX row, Func<string, RrasInterfaceIdentity?> resolve)
    {
        byte tag = row.ProjectionInfo.projectionInfoType;
        uint flags = (uint)row.dwConnectionFlags;
        bool ike = tag == PInvoke.MPRAPI_IKEV2_PROJECTION_INFO_TYPE && (flags & ~0x3bu) == 0 && (flags & 0x11) == 0x10;
        uint negotiation = uint.MaxValue;
        ulong subinterface = 0;
        string? client = null, remote = null;
        uint auth = 0, encryption = 0;
        uint? pppLocalProtocol = null, pppLocalData = null, pppRemoteProtocol = null, pppRemoteData = null, pppLcpError = null;
        if (tag == PInvoke.MPRAPI_IKEV2_PROJECTION_INFO_TYPE)
        {
            var p = row.ProjectionInfo.Ikev2ProjectionInfo;
            negotiation = p.dwIPv4NegotiationError; subinterface = p.IPv4SubInterfaceIndex;
            client = Text(p.wszAddress.AsSpan()); remote = Text(p.wszRemoteAddress.AsSpan());
            auth = p.dwAuthenticationProtocol; encryption = p.dwEncryptionMethod;
        }
        else if (tag == PInvoke.MPRAPI_PPP_PROJECTION_INFO_TYPE)
        {
            var p = row.ProjectionInfo.PppProjectionInfo;
            negotiation = p.dwIPv4NegotiationError; subinterface = p.IPv4SubInterfaceIndex;
            client = Text(p.wszAddress.AsSpan()); remote = Text(p.wszRemoteAddress.AsSpan());
            auth = (uint)p.dwAuthenticationProtocol;
            pppLocalProtocol = (uint)p.dwAuthenticationProtocol; pppLocalData = (uint)p.dwAuthenticationData;
            pppRemoteProtocol = (uint)p.dwRemoteAuthenticationProtocol; pppRemoteData = (uint)p.dwRemoteAuthenticationData;
            pppLcpError = p.dwLcpError;
        }
        IPAddress? clientIp = null, serverIp = null;
        bool addresses = negotiation == 0 && TryV4(client, out clientIp) && TryV4(remote, out serverIp) && !clientIp!.Equals(serverIp);
        string name = Text(row.wszInterfaceName.AsSpan()) ?? "";
        var identity = resolve(name);
        bool invalid = negotiation != uint.MaxValue && (client is null || remote is null);
        string status = invalid ? "InvalidProjectionText" : !ike ? "ProtocolNotProven" : !addresses ? "ProjectedIpv4Unavailable" :
            identity is null ? "InterfaceAliasNotResolved" : "CapturedAliasCorrelation";
        // The RRAS interface handle is an opaque handle, NOT an interface index/GUID/LUID.
        return new(row.guid, name, subinterface, clientIp, serverIp, tag, negotiation, identity, status)
        {
            RrasInterfaceHandle = (long)(nint)row.hInterface,
            TransportRemoteEndpoint = Text(row.wszRemoteEndpointAddress.AsSpan()),
            TransportLocalEndpoint = Text(row.wszLocalEndpointAddress.AsSpan()),
            AuthenticationProtocol = auth, EncryptionMethod = encryption, ConnectionDurationSeconds = row.dwConnectDuration,
            PppLocalAuthenticationProtocol = pppLocalProtocol, PppLocalAuthenticationData = pppLocalData,
            PppRemoteAuthenticationProtocol = pppRemoteProtocol, PppRemoteAuthenticationData = pppRemoteData, PppLcpError = pppLcpError
        };
    }

    [SupportedOSPlatform("windows6.1")]
    private static unsafe RrasInterfaceIdentity? ResolveInterface(string alias)
    {
        if (string.IsNullOrWhiteSpace(alias)) return null;
        NET_LUID_LH luid = default;
        fixed (char* name = alias)
            if (PInvoke.ConvertInterfaceAliasToLuid(new PCWSTR(name), &luid) != 0) return null;
        var row = new MIB_IF_ROW2 { InterfaceLuid = luid };
        if (PInvoke.GetIfEntry2(&row) != 0 || row.InterfaceIndex == 0 || row.InterfaceGuid == Guid.Empty ||
            row.InterfaceLuid.Value != luid.Value || Text(row.Alias.AsSpan()) != alias ||
            row.InterfaceAndOperStatusFlags.HardwareInterface || row.Type is not (23 or 131)) return null;
        return new(row.InterfaceIndex, luid.Value, row.InterfaceGuid);
    }

    internal static MPRAPI_OBJECT_HEADER Header() => new()
    {
        revision = (byte)PInvoke.MPRAPI_RAS_CONNECTION_OBJECT_REVISION_1,
        type = (byte)MPRAPI_OBJECT_TYPE.MPRAPI_OBJECT_TYPE_RAS_CONNECTION_OBJECT,
        size = checked((ushort)Marshal.SizeOf<RAS_CONNECTION_EX>())
    };
    internal static bool ValidRow(RAS_CONNECTION_EX row, HashSet<nint> handles, HashSet<Guid> ids)
    {
        var h = Header();
        nint connection = row.hConnection;
        return row.Header.revision == h.revision && row.Header.type == h.type && row.Header.size == h.size &&
            connection != 0 && connection != -1 && row.guid != Guid.Empty && (uint)row.rasQuarState <= 3 &&
            Text(row.wszInterfaceName.AsSpan()) is not null && Text(row.wszUserName.AsSpan()) is not null &&
            Text(row.wszLogonDomain.AsSpan()) is not null && Text(row.wszRemoteComputer.AsSpan()) is not null &&
            Text(row.wszRemoteEndpointAddress.AsSpan()) is not null && Text(row.wszLocalEndpointAddress.AsSpan()) is not null &&
            handles.Add(connection) && ids.Add(row.guid);
    }
    internal static string? Text(ReadOnlySpan<char> span)
    {
        int end = span.IndexOf('\0');
        if (end < 0) return null;
        foreach (char c in span[..end]) if (char.IsControl(c) || char.IsSurrogate(c)) return null;
        return span[..end].ToString();
    }
    private static bool TryV4(string? value, out IPAddress? address)
    {
        address = null;
        return IPAddress.TryParse(value, out address) && address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && address.ToString() == value;
    }
}
