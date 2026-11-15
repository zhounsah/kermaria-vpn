using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Agent;

// LAB_ONLY : aucune configuration d'interface, de route ou de DNS.
// Politique et empreinte Wintun doivent provenir d'un provisionnement fiable distinct.
internal sealed record L3WintunPolicyLab(string Mode, byte[] LocalMac, byte[] PeerMac,
    IPAddress LocalIp, IPAddress PeerIp, uint Port, ushort Vlan, ulong Revision,
    string DllPath, string DllSha256, string AdapterName,
    bool CreateAdapter = false, string? TunnelType = null);

internal interface IL3WintunLab : IDisposable
{
    byte[]? Read();
    bool Write(byte[] packet);
}

internal interface IL3TransportLab : IAsyncDisposable
{
    FrameBridgeBinding Binding { get; }
    QuicAdmissionV3Lab Admission { get; }
    ValueTask<byte[]?> ReadAsync(CancellationToken token);
    ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token);
}

internal static class L3WintunBridgeLab
{
    // La création éventuelle n'a lieu qu'après l'admission et ses contrôles.
    // Le bail d'adresse appartient à l'appelant : le pont ne configure toujours
    // ni interface, ni route, ni DNS ; il garantit seulement que le bail est pris
    // après l'ouverture du périphérique et rendu avant sa fermeture.
    internal static Task RunAsync(L3WintunPolicyLab policy, QuicTransportOptionsLab options, CancellationToken token,
        Action? authorizeCreation = null, Action<bool>? readiness = null, Action<string, int>? trace = null,
        Func<WintunDevice, CancellationToken, Task<IAsyncDisposable>>? lease = null) =>
        RunCoreAsync(policy, options, async ct => new Transport(await QuicTransportLab.ConnectV3Async(options, ct).ConfigureAwait(false)),
            ct => OpenAuthorized(policy, authorizeCreation, c => Device.OpenAsync(policy, lease, c), ct), token, readiness, trace);

    internal static Task<IL3WintunLab> OpenAuthorized(L3WintunPolicyLab policy, Action? authorizeCreation,
        Func<CancellationToken, Task<IL3WintunLab>> open, CancellationToken token)
    {
        if (policy.CreateAdapter) (authorizeCreation ?? throw new AuthenticationException("Autorisation de création absente"))();
        return open(token);
    }

    internal static async Task RunCoreAsync(L3WintunPolicyLab policy, QuicTransportOptionsLab options,
        Func<CancellationToken, Task<IL3TransportLab>> connect, Func<CancellationToken, Task<IL3WintunLab>> open, CancellationToken token,
        Action<bool>? readiness = null, Action<string, int>? trace = null)
    {
        ArgumentNullException.ThrowIfNull(policy); ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(connect); ArgumentNullException.ThrowIfNull(open);
        if (policy.Mode != "LAB_ONLY" || policy.Port == 0 || policy.Vlan is < 1 or > 4094 || policy.Revision == 0 ||
            (policy.CreateAdapter && string.IsNullOrWhiteSpace(policy.TunnelType)) ||
            (!policy.CreateAdapter && policy.TunnelType is not null) ||
            options.Binding is null || !options.Binding.Valid || !QuicTransportLab.IsLabPair(options.LocalEndPoint, options.RemoteEndPoint))
            throw new AuthenticationException("Politique LAB_ONLY invalide");
        // Copies prevent caller mutation of MACs from changing the admitted policy.
        byte[] localMac = (byte[])policy.LocalMac.Clone();
        var adapter = new IpOverEthernetAdapter(localMac, policy.PeerMac, policy.LocalIp, policy.PeerIp);
        CheckCertificates(options);
        token.ThrowIfCancellationRequested();
        await using IL3TransportLab transport = await connect(token).ConfigureAwait(false);
        QuicAdmissionV3Lab admission = transport.Admission ?? throw new AuthenticationException("Admission KVP3 absente");
        void Check()
        {
            token.ThrowIfCancellationRequested();
            CheckCertificates(options);
            // La revision de la politique est un compteur monotone que le serveur
            // refuse de faire reculer. Cote client, la propriete a preserver est
            // donc l'anti-retour : une admission plus ANCIENNE que la revision
            // provisionnee est refusee, une revision egale ou plus recente est
            // admise. L'egalite stricte refusait aussi les revisions plus
            // recentes : apres une rotation de politique, la session L3 ne
            // pouvait plus jamais se retablir, mesure du 12 novembre 2026. La
            // session L3 active applique deja cette regle (L3ActiveSession).
            // Toutes les autres liaisons — MAC, port, VLAN, organisation, hub,
            // certificats — restent verifiees terme a terme.
            if (!localMac.AsSpan().SequenceEqual(admission.Mac.Span) || admission.Port != policy.Port ||
                admission.Vlan != policy.Vlan || admission.Revision < policy.Revision ||
                transport.Binding != options.Binding with { Session = Convert.ToHexString(admission.SessionId.Span) })
                throw new AuthenticationException("Liaison KVP3 incohérente");
            _ = admission.LeaseTtlNow(SessionLeaseProtocolLab.MaximumTtl);
        }
        Check();
        using IL3WintunLab device = await open(token).ConfigureAwait(false);
        Check();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        // Un paquet refuse par le codec est ecarte, mais sa cause est distinguee :
        // trop grand signale une MTU d'interface non alignee sur ce que le tunnel
        // transporte, pas du trafic etranger. Sans cette distinction, une MTU mal
        // posee se presente comme une perte muette. Un fragment valide n'arrive
        // plus ici : il est relaye. Un fragment refuse est donc un fragment
        // malforme, ce qui merite son propre compteur.
        static string RejectionKind(byte[] packet)
        {
            if (packet.Length > IpOverEthernetAdapter.MaximumIpLength) return "tx_oversize";
            if (IpOverEthernetAdapter.IsFragment(packet)) return "tx_fragment_refused";
            return "tx_filtered";
        }
        async Task Tx()
        {
            await Task.Yield();
            int filtered = 0, oversize = 0, fragment = 0, forwarded = 0, fragmentSent = 0;
            while (true)
            {
                stop.Token.ThrowIfCancellationRequested(); Check();
                byte[]? packet = device.Read();
                if (packet is null) { await Task.Delay(10, stop.Token).ConfigureAwait(false); continue; }
                byte[] frame;
                try { frame = adapter.EncodePacket(packet); }
                catch (InvalidDataException)
                {
                    // Windows may emit IPv6, link-local or unrelated IPv4 traffic on Wintun.
                    // Drop it without sending it to KVP3 or tearing down an admitted session.
                    string kind = RejectionKind(packet);
                    int count = kind switch
                    {
                        "tx_oversize" => ++oversize,
                        "tx_fragment_refused" => ++fragment,
                        _ => ++filtered,
                    };
                    if (count <= 5 || count % 100 == 0) trace?.Invoke(kind, count);
                    await Task.Delay(10, stop.Token).ConfigureAwait(false);
                    continue;
                }
                stop.Token.ThrowIfCancellationRequested(); Check();
                await transport.WriteAsync(frame, stop.Token).ConfigureAwait(false);
                if (++forwarded <= 5 || forwarded % 100 == 0) trace?.Invoke("tx_forwarded", forwarded);
                // Le trafic fragmente est compte a part : il traverse desormais le
                // tunnel, et son volume dit si la MTU posee suffit a l'usage reel.
                if (IpOverEthernetAdapter.IsFragment(packet) &&
                    (++fragmentSent <= 5 || fragmentSent % 100 == 0)) trace?.Invoke("tx_fragment_sent", fragmentSent);
            }
        }
        async Task Rx()
        {
            await Task.Yield();
            int forwarded = 0, filtered = 0, fragmentReceived = 0;
            while (true)
            {
                stop.Token.ThrowIfCancellationRequested(); Check();
                byte[] frame = await transport.ReadAsync(stop.Token).ConfigureAwait(false) ?? throw new EndOfStreamException("Transport fermé");
                stop.Token.ThrowIfCancellationRequested(); Check();
                byte[] packet;
                try { packet = adapter.DecodeFrame(frame); }
                catch (InvalidDataException)
                {
                    // Un hub L2 diffuse ARP, multicast et les trames destinées aux
                    // autres ports du même VLAN ; une trame mal formée peut aussi
                    // venir de n'importe quel port. Aucune n'est destinée à cette
                    // session : l'écarter comme le fait déjà le sens TX, plutôt que
                    // de laisser un tiers du VLAN rompre une admission valide.
                    if (++filtered <= 5 || filtered % 100 == 0) trace?.Invoke("rx_filtered", filtered);
                    continue;
                }
                stop.Token.ThrowIfCancellationRequested(); Check();
                if (!device.Write(packet)) throw new IOException("Anneau Wintun plein");
                if (++forwarded <= 5 || forwarded % 100 == 0) trace?.Invoke("rx_forwarded", forwarded);
                if (IpOverEthernetAdapter.IsFragment(packet) &&
                    (++fragmentReceived <= 5 || fragmentReceived % 100 == 0)) trace?.Invoke("rx_fragment_received", fragmentReceived);
            }
        }
        async Task Watch()
        {
            await Task.Yield();
            while (true) { stop.Token.ThrowIfCancellationRequested(); Check(); await Task.Delay(100, stop.Token).ConfigureAwait(false); }
        }
        Task tx = Tx(), rx = Rx(), watch = Watch();
        try { readiness?.Invoke(true); await await Task.WhenAny(tx, rx, watch).ConfigureAwait(false); }
        finally
        {
            readiness?.Invoke(false);
            stop.Cancel();
            // No device disposal until both directions have ceased using it.
            try { await Task.WhenAll(tx, rx, watch).ConfigureAwait(false); } catch { }
        }
    }

    private static void CheckCertificates(QuicTransportOptionsLab options)
    {
        var now = DateTime.UtcNow;
        var client = options.ClientCertificate;
        var root = options.ServerRoot;
        if (client is null || root is null || !client.HasPrivateKey || now < client.NotBefore.ToUniversalTime() ||
            now >= client.NotAfter.ToUniversalTime() || now < root.NotBefore.ToUniversalTime() || now >= root.NotAfter.ToUniversalTime() ||
            !client.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any(e => e.EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>().Any(o => o.Value == "1.3.6.1.5.5.7.3.2")) ||
            !root.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority))
            throw new AuthenticationException("Certificats LAB_ONLY invalides ou expirés");
    }

    private sealed class Device(WintunDevice device, IAsyncDisposable? lease) : IL3WintunLab
    {
        internal static async Task<IL3WintunLab> OpenAsync(L3WintunPolicyLab p,
            Func<WintunDevice, CancellationToken, Task<IAsyncDisposable>>? lease, CancellationToken token)
        {
            var device = WintunDevice.Load(p.DllPath, p.DllSha256);
            IAsyncDisposable? held = null;
            try
            {
                device.Open(p.AdapterName, p.CreateAdapter, p.TunnelType);
                device.Start();
                if (lease is not null) held = await lease(device, token).ConfigureAwait(false);
                return new Device(device, held);
            }
            catch (Exception error)
            {
                // Le bail est rendu avant la fermeture : l'adresse et le DNS de la
                // session ne doivent pas survivre à un démarrage incomplet.
                try { if (held is not null) await held.DisposeAsync().ConfigureAwait(false); }
                catch (Exception cleanup) { device.Dispose(); throw new AggregateException("Bail d'adresse non rendu", error, cleanup); }
                device.Dispose();
                throw;
            }
        }
        public byte[]? Read() => device.TryReadPacket();
        public bool Write(byte[] packet) => device.TryWritePacket(packet);
        public void Dispose()
        {
            try { lease?.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
            finally { device.Dispose(); }
        }
    }
    private sealed class Transport(QuicTransportLab transport) : IL3TransportLab
    {
        public FrameBridgeBinding Binding => transport.Binding;
        public QuicAdmissionV3Lab Admission => transport.AdmissionV3 ?? throw new AuthenticationException("KVP3 absent");
        public ValueTask<byte[]?> ReadAsync(CancellationToken token) => transport.ReadAsync(token);
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token) => transport.WriteAsync(frame, token);
        public ValueTask DisposeAsync() => transport.DisposeAsync();
    }
}
