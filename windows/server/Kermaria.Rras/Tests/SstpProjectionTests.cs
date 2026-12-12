using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Rras;
using Kermaria.Rras;
using System.Text.Json;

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
        Check(!observed.AuthenticatedPrincipalAttested && !observed.AdmissionEnabled, "reported name is not an authenticated principal or admission");

        var page = new SstpProjectionPage();
        Check(page.TryAdd(row, now), "complete SSTP row accepted");
        bad = row; bad.guid = Guid.NewGuid(); bad.hConnection = new HANDLE(48); bad.wszLogonDomain.AsSpan().Clear();
        Check(page.TryAdd(bad, now), "incomplete SSTP row counted");
        var other = row; other.guid = Guid.NewGuid(); other.hConnection = new HANDLE(49); other.dwDeviceType = 9;
        Check(page.TryAdd(other, now), "non-SSTP row ignored");
        var snapshot = page.Snapshot();
        Check(snapshot.SstpDeviceRows == 2 && snapshot.UnusableSstpDeviceRows == 1 && snapshot.Sessions.Count == 1 &&
            !snapshot.AuthenticatedPrincipalAttested && !snapshot.AdmissionEnabled, "separate complete and unusable rows without granting identity");
        Check(!page.TryAdd(bad, now), "duplicate identifier rejected even for incomplete rows");

        using var summary = JsonDocument.Parse(SstpOperatorOutput.Format(snapshot, false));
        Check(summary.RootElement.GetProperty("sstpDeviceRows").GetInt32() == 2 &&
            summary.RootElement.GetProperty("incompleteSstpRows").GetInt32() == 1 &&
            summary.RootElement.GetProperty("reportedSessions").ValueKind == JsonValueKind.Null &&
            !summary.RootElement.GetProperty("authenticatedPrincipalAttested").GetBoolean() &&
            !summary.RootElement.GetProperty("admissionEnabled").GetBoolean() &&
            !summary.RootElement.ToString().Contains("fixture-user"), "summary does not expose identity or grant proof");
        using var details = JsonDocument.Parse(SstpOperatorOutput.Format(snapshot, true));
        var report = details.RootElement.GetProperty("reportedSessions")[0];
        Check(report.GetProperty("sessionId").GetGuid() == row.guid &&
            report.GetProperty("reportedUser").GetString() == "fixture-user" &&
            report.GetProperty("reportedDomain").GetString() == "fixture-domain", "explicit details preserve reported identity and session");
        using var unavailable = JsonDocument.Parse(SstpOperatorOutput.Format(new(SessionReadStatus.Unavailable, [], 124), true));
        Check(unavailable.RootElement.GetProperty("sstpDeviceRows").ValueKind == JsonValueKind.Null &&
            unavailable.RootElement.GetProperty("completeSstpEapIpv4").ValueKind == JsonValueKind.Null &&
            unavailable.RootElement.GetProperty("reportedSessions").ValueKind == JsonValueKind.Null,
            "unavailable is not an empty observation");
        Console.WriteLine("PASS SSTP RRAS level-4 projection and operator output fixtures; no principal attestation or admission");
    }

    private static void Check(bool success, string scenario)
    {
        if (!success) throw new InvalidOperationException(scenario);
    }
}
