using System.Text.Json;
using Kermaria.NativeGateway.Transport;
using static Kermaria.NativeGateway.Transport.WindowsL2tpIpsecEvidenceSource;

internal static class L2tpKernelObservationTests
{
    internal static int Run()
    {
        int checks = 0;
        void Check(bool ok, string description) { if (!ok) throw new Exception(description); checks++; }
        var now = new DateTimeOffset(2026, 12, 12, 12, 0, 0, TimeSpan.Zero);
        var expected = new L2tpStrongSwanTransport("192.0.2.1", "192.0.2.2", 100, 200);
        Side In(uint spi, ushort port) => new(1, expected.LocalIp, expected.RemoteIp, 7, spi, true, 4500, port);
        Side Out(uint spi, ushort port) => new(1, expected.LocalIp, expected.RemoteIp, 7, spi, true, 4500, port);
        var a = new TransportContext(10, In(100, 60001), Out(200, 60001));
        var b = new TransportContext(11, In(101, 60002), Out(201, 60002));
        var unrelated = new TransportContext(12,
            new(1, "192.0.2.9", "192.0.2.10", 7, 102, true), null);
        var wildcard = new TransportContext(13, new(1, "0.0.0.0", expected.RemoteIp, 7, 0, false), null);
        Check(MatchStrongSwanTransport([a], expected, now)?.SaContextId == 10,
            "unambiguous existing binding remains accepted");
        Check(MatchStrongSwanTransport([a, b], expected, now) is null,
            "two contexts sharing endpoints remain ambiguous despite distinct SPIs and NAT ports");
        Check(MatchStrongSwanTransport([a, wildcard], expected, now) is null,
            "wildcard context prevents binding");
        Check(MatchStrongSwanTransport([a with { Outbound = Out(201, 60001) }], expected, now) is null,
            "wrong outbound SPI rejected");
        Check(MatchStrongSwanTransport([a with { Outbound = null }], expected, now) is null,
            "missing outbound SA rejected");
        Check(AssessStrongSwanContexts([a], expected, now) is { Status: L2tpWfpCorrelationStatus.Matched, Binding.SaContextId: 10 },
            "single exact context reports an inventory match");
        Check(AssessStrongSwanContexts([unrelated], expected, now) is { Status: L2tpWfpCorrelationStatus.NoMatchingContext, Binding: null },
            "no overlapping context is distinguishable from ambiguity");
        Check(AssessStrongSwanContexts([a, b], expected, now) is { Status: L2tpWfpCorrelationStatus.MultipleMatchingContexts, Binding: null } &&
            AssessStrongSwanContexts([a, wildcard], expected, now).Status == L2tpWfpCorrelationStatus.MultipleMatchingContexts,
            "overlapping exact or wildcard contexts refuse even a matching SPI pair");
        Check(AssessStrongSwanContexts([a with { Outbound = null }], expected, now) is { Status: L2tpWfpCorrelationStatus.IncompleteContext, Binding: null } &&
            AssessStrongSwanContexts([a with { Inbound = In(100, 60001) with { Cipher = null } }], expected, now).Status == L2tpWfpCorrelationStatus.IncompleteContext,
            "missing side or cipher reports an incomplete context");
        Check(AssessStrongSwanContexts([a with { Outbound = Out(201, 60001) }], expected, now) is { Status: L2tpWfpCorrelationStatus.TransportMismatch, Binding: null },
            "wrong lease SPI reports a mismatch without granting a binding");
        var snapshot = ProjectDiagnosticContexts([a, b, wildcard, unrelated], expected.LocalIp, expected.RemoteIp, now);
        Check(!snapshot.PacketAssociationAvailable && snapshot.Contexts.Count == 3 && snapshot.ObservedAt == now,
            "diagnostics retain all overlapping contexts and disclaim packet attribution");
        Check(snapshot.Contexts[0].Inbound is { EndpointScope: "exact", Spi: 100, ExactL2tpSelectors: true,
            LocalUdpEncapsulationPortRaw: 4500, RemoteUdpEncapsulationPortRaw: 60001 } &&
            snapshot.Contexts[1].Outbound?.RemoteUdpEncapsulationPortRaw == 60002,
            "both directions preserve native context and NAT-T port observations");
        Check(snapshot.Contexts[2].Inbound is { EndpointScope: "wildcard", Spi: null, ExactL2tpSelectors: false,
            LocalUdpEncapsulationPortRaw: null, RemoteUdpEncapsulationPortRaw: null } && snapshot.Contexts[2].Outbound is null,
            "unknown values and wildcard remain explicit");
        string json = JsonSerializer.Serialize(snapshot);
        Check(!json.Contains(expected.LocalIp, StringComparison.Ordinal) && !json.Contains(expected.RemoteIp, StringComparison.Ordinal),
            "diagnostic output does not disclose endpoint addresses");
        return checks;
    }
}
