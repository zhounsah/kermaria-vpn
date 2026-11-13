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
    internal static Task RunAsync(L3WintunPolicyLab policy, QuicTransportOptionsLab options, CancellationToken token,
        Action? authorizeCreation = null, Action<bool>? readiness = null, Action<string, int>? trace = null) =>
        RunCoreAsync(policy, options, async ct => new Transport(await QuicTransportLab.ConnectV3Async(options, ct).ConfigureAwait(false)),
            () => OpenAuthorized(policy, authorizeCreation, () => Device.Open(policy)), token, readiness, trace);

    internal static IL3WintunLab OpenAuthorized(L3WintunPolicyLab policy, Action? authorizeCreation, Func<IL3WintunLab> open)
    {
        if (policy.CreateAdapter) (authorizeCreation ?? throw new AuthenticationException("Autorisation de création absente"))();
        return open();
    }

    internal static async Task RunCoreAsync(L3WintunPolicyLab policy, QuicTransportOptionsLab options,
        Func<CancellationToken, Task<IL3TransportLab>> connect, Func<IL3WintunLab> open, CancellationToken token,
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
            if (!localMac.AsSpan().SequenceEqual(admission.Mac.Span) || admission.Port != policy.Port ||
                admission.Vlan != policy.Vlan || admission.Revision != policy.Revision ||
                transport.Binding != options.Binding with { Session = Convert.ToHexString(admission.SessionId.Span) })
                throw new AuthenticationException("Liaison KVP3 incohérente");
            _ = admission.LeaseTtlNow(SessionLeaseProtocolLab.MaximumTtl);
        }
        Check();
        using IL3WintunLab device = open();
        Check();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        async Task Tx()
        {
            await Task.Yield();
            int filtered = 0, forwarded = 0;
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
                    if (++filtered <= 5 || filtered % 100 == 0) trace?.Invoke("tx_filtered", filtered);
                    await Task.Delay(10, stop.Token).ConfigureAwait(false);
                    continue;
                }
                stop.Token.ThrowIfCancellationRequested(); Check();
                await transport.WriteAsync(frame, stop.Token).ConfigureAwait(false);
                if (++forwarded <= 5 || forwarded % 100 == 0) trace?.Invoke("tx_forwarded", forwarded);
            }
        }
        async Task Rx()
        {
            await Task.Yield();
            int forwarded = 0;
            while (true)
            {
                stop.Token.ThrowIfCancellationRequested(); Check();
                byte[] frame = await transport.ReadAsync(stop.Token).ConfigureAwait(false) ?? throw new EndOfStreamException("Transport fermé");
                stop.Token.ThrowIfCancellationRequested(); Check();
                byte[] packet = adapter.DecodeFrame(frame);
                stop.Token.ThrowIfCancellationRequested(); Check();
                if (!device.Write(packet)) throw new IOException("Anneau Wintun plein");
                if (++forwarded <= 5 || forwarded % 100 == 0) trace?.Invoke("rx_forwarded", forwarded);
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

    private sealed class Device(WintunDevice device) : IL3WintunLab
    {
        internal static Device Open(L3WintunPolicyLab p)
        {
            var device = WintunDevice.Load(p.DllPath, p.DllSha256);
            try { device.Open(p.AdapterName, p.CreateAdapter, p.TunnelType); device.Start(); return new(device); }
            catch { device.Dispose(); throw; }
        }
        public byte[]? Read() => device.TryReadPacket();
        public bool Write(byte[] packet) => device.TryWritePacket(packet);
        public void Dispose() => device.Dispose();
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
