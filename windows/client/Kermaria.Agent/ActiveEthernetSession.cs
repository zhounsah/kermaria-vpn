using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Agent;

// Connects an explicitly selected existing miniport to the KVP4 TLS session.
// Kernel ownership, readiness, draining and lease revocation stay in the
// existing KVD2 orchestrator; no adapter is installed or created here.
internal static class ActiveEthernetSession
{
    private sealed class BoundTransport(IActiveTransport transport, FrameBridgeBinding binding) : IBoundTlsAdmission
    {
        public QuicAdmissionV3Lab Admission => transport.Admission;
        public FrameBridgeBinding Binding { get; } = binding with { Session = Convert.ToHexString(transport.Admission.SessionId.Span) };
        public ValueTask<byte[]?> ReadAsync(CancellationToken token) => transport.ReadAsync(token);
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token) => transport.WriteAsync(frame, token);
        public ValueTask DisposeAsync() => transport.DisposeAsync();
        internal Task Revalidate(CandidateVpnRevocation? fresh, CancellationToken stop) => L3ActiveSession.RevalidateTransportAsync(transport, fresh, stop);
        internal string Kind => transport.Kind;
    }

    internal static async Task RunAsync(L3ActiveProfile p, Guid interfaceId, DirectoryCredential? credentials,
        X509Certificate2 root, X509Certificate2? client, CandidateVpnRevocation? fresh,
        IPAddress local, HttpConnectProxy? proxy, VerifiedLabL3Authorization? labAuthorization,
        Action<bool> ready, Action<string?>? transportStatus, CancellationToken stop)
    {
        if (interfaceId == Guid.Empty || p.WssEndpoint is not null || p.NetworkAccessEndpoint is not null ||
            p.DnsServers is { Length: > 0 })
            throw new InvalidDataException("Configuration Ethernet incompatible avec cette session");
        var miniport = PilotMiniports.Discover().SingleOrDefault(a => a.InterfaceGuid == interfaceId)
            ?? throw new InvalidDataException("Adaptateur Ethernet Kermaria installé introuvable");
        if (!string.Equals(miniport.MacHex, p.LocalMac, StringComparison.OrdinalIgnoreCase))
            throw new AuthenticationException("MAC de l’adaptateur différente du profil autorisé");
        var profile = new AuthorizedSessionProfileLab(miniport.Luid, Convert.FromHexString(miniport.InstanceHex),
            Convert.FromHexString(miniport.MacHex), p.Organization, p.Hub, p.Port, p.Vlan);
        var endpoints = ActiveTlsSelection.ProfileEndpoints(p);
        var first = new IPEndPoint(IPAddress.Parse(endpoints[0].Address), endpoints[0].Port);
        IPAddress physicalBinding = local;
        // The options object supplies only the requested scope/binding to the
        // common lease lifecycle. The connector below uses the actual optional
        // client certificate and never calls the legacy QUIC connector.
        var options = new QuicTransportOptionsLab(new IPEndPoint(local, 0), first, p.ServerName, root, client!,
            new FrameBridgeBinding(miniport.InstanceHex, p.Organization, p.Hub, "pending", 1),
            Scope: TransportScopeLab.Production, DriverIdentity: DriverControlIdentityLab.Production);
        try
        {
            await SessionOrchestratorLab.RunCoreAsync(profile, options,
                () => new SessionControlLab(DriverControlLab.Open(DriverControlIdentityLab.Production)),
                async (requested, cancellation) => {
                    var selected = await ActiveTlsSelection.ConnectViaAsync(endpoints, proxy, async (path, token) => {
                        var source = p.AutomaticTransportBinding ? ActiveTransportBinding.Resolve(p, path.Physical.Address, path.Physical.Port) : local;
                        var connected = await TlsTransportActive.ConnectAsync(new IPEndPoint(source, 0), path.Target, p.ServerName,
                            root, client, p.Organization, p.Hub, fresh, token, labAuthorization, path.Proxy,
                            p.TlsServerCertificateSha256, credentials, 2, p.Authentication == "CommercialCertificate");
                        physicalBinding = source;
                        return connected;
                    }, cancellation);
                    return new BoundTransport(selected, requested.Binding);
                }, stop,
                verifyAdmission: (transport, expected, identity, requested) => {
                    if (transport is not BoundTransport bound || !bound.Admission.Matches(expected, identity) ||
                        bound.Admission.Revision != p.Revision || bound.Binding.Instance != requested.Instance ||
                        bound.Binding.Generation != requested.Generation)
                        throw new AuthenticationException("Admission Ethernet incohérente");
                    return bound.Binding;
                },
                kernelReadiness: new ActiveTrialReadinessGateLab(), recoveryFence: new KernelRecoveryFenceTrialLab(),
                requireReadinessCapability: true,
                runFrames: async (control, identity, binding, transport, lease, cancellation) => {
                    var bound = (BoundTransport)transport;
                    if (control is not IReadinessSessionControlLab readiness) throw new InvalidDataException("Contrôle KVD2 indisponible");
                    using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
                    async Task Watch() {
                        while (true) {
                            linked.Token.ThrowIfCancellationRequested();
                            labAuthorization?.CheckTime(DateTimeOffset.UtcNow);
                            if (p.AutomaticTransportBinding && !ActiveTransportBinding.IsAssigned(physicalBinding, p.AdapterName))
                                throw new IOException("Réseau physique modifié");
                            _ = bound.Admission.LeaseTtlNow(SessionLeaseProtocolLab.MaximumTtl);
                            await bound.Revalidate(fresh, linked.Token);
                            if (L3ActiveSession.RequirePolicyService) await InstalledPolicy.Require(p, linked.Token);
                            await Task.Delay(TimeSpan.FromSeconds(5), linked.Token);
                        }
                    }
                    Task watch = Watch();
                    Task frames = SessionOrchestratorLab.RunReadinessFramesAsync(control, readiness, identity, binding, lease, bound,
                        linked.Token, () => bound.Admission.LeaseTtlNow(SessionLeaseProtocolLab.MaximumTtl),
                        accepted: _ => { transportStatus?.Invoke(bound.Kind); ready(true); });
                    try { await await Task.WhenAny(frames, watch); }
                    finally {
                        linked.Cancel();
                        try { ready(false); } finally { transportStatus?.Invoke(null); }
                        try { await Task.WhenAll(frames, watch); } catch { }
                    }
                });
        }
        catch (ReadinessDrainPendingException pending)
        {
            // Retain TLS certificates until all synchronous IOCTLs have drained.
            try { await pending.Completion; } catch { }
            throw;
        }
    }
}
