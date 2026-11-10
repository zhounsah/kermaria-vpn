using Kermaria.NativeGateway.Transport;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Rras;

internal static class NativeDecoderTests
{
    internal static int Run()
    {
        int n = 0;
        void Check(bool ok, string name) { if (!ok) throw new Exception(name); n++; }
        var row = new RAS_CONNECTION_EX { Header = NativeRrasConnectionReader.Header(), guid = Guid.NewGuid(),
            hConnection = new HANDLE(1), hInterface = new HANDLE(2), dwConnectionFlags = (RAS_FLAGS)0x10 };
        "test-ppp".AsSpan().CopyTo(row.wszInterfaceName.AsSpan());
        row.ProjectionInfo.projectionInfoType = (byte)PInvoke.MPRAPI_IKEV2_PROJECTION_INFO_TYPE;
        ref var ike = ref row.ProjectionInfo.Ikev2ProjectionInfo;
        "10.254.84.2".AsSpan().CopyTo(ike.wszAddress.AsSpan());
        "10.254.84.1".AsSpan().CopyTo(ike.wszRemoteAddress.AsSpan());
        ike.IPv4SubInterfaceIndex = ulong.MaxValue - 1;
        var identity = new RrasInterfaceIdentity(99, 1234, Guid.NewGuid());
        var detail = NativeRrasConnectionReader.DecodeProjection(row, _ => identity);
        Check(detail.ClientAddress?.ToString() == "10.254.84.2" && detail.ServerAddress?.ToString() == "10.254.84.1", "decode real SDK projection fields");
        Check(detail.Ipv4SubInterfaceIndex == ulong.MaxValue - 1 && detail.ResolvedInterface?.Index == 99, "subinterface not truncated or cast to IFINDEX");
        Check(detail.RrasInterfaceHandle == 2, "opaque RRAS handle captured separately");
        Check(NativeRrasConnectionReader.ValidRow(row, [], []), "valid native row");
        var handles = new HashSet<nint>(); var ids = new HashSet<Guid>();
        Check(NativeRrasConnectionReader.ValidRow(row, handles, ids) && !NativeRrasConnectionReader.ValidRow(row, handles, ids), "reject duplicate handles/GUIDs");
        Check(NativeRrasConnectionReader.DecodeProjection(row, _ => null).CoordinatesStatus == "InterfaceAliasNotResolved", "no interface guess");
        ike.dwIPv4NegotiationError = 123;
        Check(NativeRrasConnectionReader.DecodeProjection(row, _ => identity).CoordinatesStatus == "ProjectedIpv4Unavailable", "negotiation failed");
        ike.dwIPv4NegotiationError = 0;
        row.dwConnectionFlags = (RAS_FLAGS)0x80000010;
        Check(NativeRrasConnectionReader.DecodeProjection(row, _ => identity).CoordinatesStatus == "ProtocolNotProven", "unknown flags fail closed");
        row.ProjectionInfo = default;
        row.ProjectionInfo.projectionInfoType = (byte)PInvoke.MPRAPI_PPP_PROJECTION_INFO_TYPE;
        row.dwConnectionFlags = (RAS_FLAGS)1;
        ref var ppp = ref row.ProjectionInfo.PppProjectionInfo;
        "10.254.84.2".AsSpan().CopyTo(ppp.wszAddress.AsSpan());
        "10.254.84.1".AsSpan().CopyTo(ppp.wszRemoteAddress.AsSpan());
        Check(NativeRrasConnectionReader.DecodeProjection(row, _ => identity).CoordinatesStatus == "ProtocolNotProven", "PPP does not prove L2TP");
        row.Header.size = 1;
        Check(!NativeRrasConnectionReader.ValidRow(row, [], []), "invalid header");
        Check(NativeRrasConnectionReader.Text(new[] { 'x', 'y' }) is null, "unterminated native string");
        Check(NativeRrasConnectionReader.Text(new[] { 'x', '\n', '\0' }) is null, "control characters");
        return n;
    }
}
