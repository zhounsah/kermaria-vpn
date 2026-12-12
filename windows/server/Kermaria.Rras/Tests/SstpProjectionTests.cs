using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Rras;
using Kermaria.Rras;

internal static class SstpProjectionTests
{
    internal static void Run()
    {
        var now = DateTimeOffset.UtcNow;
        var started = now.AddSeconds(-5);
        var ticks = started.ToFileTime();
        var row = new RAS_CONNECTION_4
        {
            guid = Guid.NewGuid(),
            dwDeviceType = 14,
            dwConnectionFlags = (RAS_FLAGS)2,
            hConnection = new HANDLE(46),
            hInterface = new HANDLE(47),
        };
        row.connectionStartTime.dwLowDateTime = unchecked((int)ticks);
        row.connectionStartTime.dwHighDateTime = (int)(ticks >> 32);
        "fixture-user".AsSpan().CopyTo(row.wszUserName.AsSpan());
        "fixture-domain".AsSpan().CopyTo(row.wszLogonDomain.AsSpan());
        row.ProjectionInfo.projectionInfoType = 1;
        ref var ppp = ref row.ProjectionInfo.Anonymous.PppProjectionInfo;
        "192.168.3.4".AsSpan().CopyTo(ppp.wszAddress.AsSpan());
        "192.168.3.1".AsSpan().CopyTo(ppp.wszRemoteAddress.AsSpan());
        ppp.IPv4SubInterfaceIndex = 99;
        ppp.dwAuthenticationProtocol = (PPP_LCP)0xC227;
        ppp.dwEapTypeId = 25;
        ppp.dwEmbeddedEAPTypeId = 26;
        var observed = SstpProjectionDecoder.Decode(row, now);
        Check(observed is { InterfaceIndex: 99, ClientEapType: 25, ClientInnerEapType: 26 } &&
            observed.StartedAt == started && observed.SessionId == row.guid &&
            observed.Identity == new RrasReportedIdentity("fixture-user", "fixture-domain") &&
            observed.ClientIp.ToString() == "192.168.3.4" && observed.ServerIp.ToString() == "192.168.3.1",
            "device, PPP addresses, EAP, stage time and interface in the same row");
        var bad = row;
        bad.dwDeviceType = 9;
        Check(SstpProjectionDecoder.Decode(bad, now) is null, "same PPP under L2TP is not SSTP");
        bad = row;
        bad.ProjectionInfo.Anonymous.PppProjectionInfo.dwAuthenticationProtocol = 0;
        Check(SstpProjectionDecoder.Decode(bad, now) is null, "EAP method without negotiated EAP");
        bad = row;
        bad.ProjectionInfo.Anonymous.PppProjectionInfo.dwEmbeddedEAPTypeId = 0;
        Check(SstpProjectionDecoder.Decode(bad, now) is null, "incomplete PEAP");
        bad = row;
        bad.ProjectionInfo.Anonymous.PppProjectionInfo.dwIPv4NegotiationError = 5;
        Check(SstpProjectionDecoder.Decode(bad, now) is null, "PPP IPv4 not negotiated");
        bad = row;
        bad.hInterface = default;
        Check(SstpProjectionDecoder.Decode(bad, now) is null, "missing expected interface handle");
        Check(SstpProjectionDecoder.Decode(row, started.AddSeconds(-1)) is null, "future connection start");
        bad = row;
        bad.wszLogonDomain.AsSpan().Clear();
        Check(SstpProjectionDecoder.Decode(bad, now) is null, "missing reported domain");
        Check(!observed!.ToString().Contains("fixture-user"), "identity omitted from default formatting");
        Console.WriteLine("PASS SSTP RRAS level-4 projection fixtures (9 checks)");
    }

    private static void Check(bool success, string scenario)
    {
        if (!success) throw new InvalidOperationException(scenario);
    }
}
