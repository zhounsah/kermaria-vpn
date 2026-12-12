using System.Collections.Concurrent;
using System.Diagnostics.Tracing;
using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.Host;

internal static class OpenVpnHostBootstrapTests
{
    internal static async Task RunAsync()
    {
        if (!ManagedNativeContract.OpenVpnCandidateBuild) return;
        using var listener = new FixtureAudit();
        await ExerciseAsync(wrongPeer: false);
        Require(listener.Phases.ToArray().SequenceEqual(["bootstrap", "active", "closed"]));
        await ExerciseAsync(wrongPeer: true);
        Require(!listener.Phases.Skip(3).Any(phase => phase is "bootstrap" or "active"));
        Console.WriteLine("PASS OpenVPN provisionné fermé par défaut, sélection explicite, bootstrap ordonné et refus du pair divergent");
    }

    private static async Task ExerciseAsync(bool wrongPeer)
    {
        var config = Fixture.Config() with { EnabledProtocols = ["openvpn"], OpenVpnRegistrationSha256 = new('E', 64) };
        HostConfiguration.Validate(config);
        var clock = new FixtureClock();
        var events = new ConcurrentQueue<string>();
        var ledger = new HostLedger(new MemoryStore(), HostConfiguration.StateDigest(config));
        var admission = new FixtureAdmission(events);
        var transport = new CommunityTransportFixture(config, clock, events, wrongPeer);
        await using var coordinator = new HostCoordinator(config, ledger, admission, transport, clock, (_, _) => { });
        var context = Fixture.Context(clock, Guid.NewGuid()) with { Protocol = "openvpn" };
        var selection = Decode(await coordinator.HandleAsync(new("protocols", Guid.NewGuid(), Guid.Empty), false, default));
        Require(selection.ProtocolSelection is { Revision: 1, Provisioned: ["openvpn"], Enabled: [] });
        var refused = Decode(await coordinator.HandleAsync(new("open", Guid.NewGuid(), context.LeaseId, context), true, default));
        Require(!refused.Success && refused.State == "native-protocol-disabled" && transport.OpenCalls == 0);
        var enabled = Decode(await coordinator.HandleAsync(new("set-protocols", Guid.NewGuid(), Guid.Empty,
            ExpectedProtocolRevision: 1, EnabledProtocols: ["openvpn"]), true, default));
        Require(enabled.ProtocolSelection is { Revision: 2, Enabled: ["openvpn"] });
        var opened = Decode(await coordinator.HandleAsync(new("open", Guid.NewGuid(), context.LeaseId, context), true, default));
        if (wrongPeer)
        {
            Require(!opened.Success && admission.Bootstraps == 0 && !events.Contains("community.ack"));
            return;
        }
        Require(opened.State == "staged" && admission.Permits == 0);
        Require(events.ToArray().SequenceEqual(["bootstrap.open", "community.ack"]));
        var confirmation = context with { ExpiresAt = clock.GetUtcNow().AddSeconds(50) };
        Require(Decode(await coordinator.HandleAsync(new("confirm", Guid.NewGuid(), context.LeaseId,
            confirmation, config.RasFirstClientIp, config.RasGatewayIp), true, default)).Success);
        Require(events.ToArray().SequenceEqual(["bootstrap.open", "community.ack", "transport.confirm", "bootstrap.close", "permit.open"]));
        Require(Decode(await coordinator.HandleAsync(new("close", Guid.NewGuid(), context.LeaseId), true, default)).Success);
        Require(events.ToArray().TakeLast(2).SequenceEqual(["permit.close", "transport.close"]));
        var disabled = Decode(await coordinator.HandleAsync(new("set-protocols", Guid.NewGuid(), Guid.Empty,
            ExpectedProtocolRevision: 2, EnabledProtocols: []), true, default));
        Require(disabled.ProtocolSelection is { Revision: 3, Enabled: [] });
    }

    private static NativeBackendReply Decode(byte[] reply) => ManagedNativeContract.Read<NativeBackendReply>(reply);
    private static void Require(bool expected)
    {
        if (!expected) throw new InvalidOperationException("Ordre d'autorisation Community inattendu.");
    }

    private sealed class FixtureAudit : EventListener
    {
        internal readonly ConcurrentQueue<string> Phases = new();
        protected override void OnEventSourceCreated(EventSource eventSource)
        {
            if (eventSource.Name == "Kermaria-NativeGateway-Host")
                EnableEvents(eventSource, EventLevel.Informational);
        }

        protected override void OnEventWritten(EventWrittenEventArgs eventData)
        {
            if (eventData.EventId == 6 && eventData.Payload is { Count: 2 } &&
                eventData.Payload[1] is string phase)
                Phases.Enqueue(phase);
        }
    }

    private sealed class CommunityTransportFixture(NativeGatewayRuntimeConfig config, FixtureClock clock,
        ConcurrentQueue<string> events, bool wrongPeer) : INativeHostTransport, IOpenVpnBootstrapTransport
    {
        private readonly byte[] stageSecret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"u8.ToArray();
        private NativeHostCryptoBinding? proof;
        internal int OpenCalls { get; private set; }
        public void EnsureRuntimeReady() { }

        public Task<NativeHostTransportOpen> OpenAsync(NativeBackendContext context, CancellationToken token)
        {
            OpenCalls++;
            var instance = Guid.NewGuid();
            var tap = Guid.NewGuid();
            var cert = wrongPeer ? new string('C', 64) : context.ClientCertificateSha256;
            var evidence = new OpenVpnPeerEvidence(instance, 37, 100, 0, 0, context.LeaseId, context.Organization, context.Hub,
                context.PolicyRevision, cert, OpenVpnPeerEvidence.StageSecretDigest(stageSecret), tap, 27,
                config.RasFirstClientIp, config.RasGatewayIp);
            proof = new NativeHostCryptoBinding(context.LeaseId, config.RasFirstClientIp, config.RasGatewayIp, 27, tap,
                "openvpn", "community:" + instance.ToString("D"), true, true, clock.GetUtcNow())
                { OpenVpnPeer = evidence };
            return Task.FromResult(new NativeHostTransportOpen(this, new(config.RasGatewayIp, config.RasPoolPrefix,
                config.RasFirstClientIp, 11940, config.ServerCertificateThumbprint, null, null, null, stageSecret)
                { OpenVpnServerCertificateSha256 = new string('A', 64) }));
        }

        public Task<NativeHostCryptoBinding?> ObserveAsync(object holder, string? nativeClientIp, CancellationToken token) =>
            Task.FromResult(proof);

        public Task AcknowledgeBootstrapAsync(object holder, NativeHostCryptoBinding binding,
            Action verifyEffectiveBootstrap, CancellationToken token)
        {
            verifyEffectiveBootstrap();
            events.Enqueue("community.ack");
            return Task.CompletedTask;
        }

        public Task ConfirmAsync(object holder, NativeBackendContext activeContext, NativeHostCryptoBinding binding, CancellationToken token)
        {
            events.Enqueue("transport.confirm");
            return Task.CompletedTask;
        }

        public Task RenewAsync(object holder, NativeBackendContext activeContext, NativeHostCryptoBinding binding, CancellationToken token) =>
            throw new NotSupportedException();

        public Task CloseAsync(object holder, CancellationToken token)
        {
            events.Enqueue("transport.close");
            return Task.CompletedTask;
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
