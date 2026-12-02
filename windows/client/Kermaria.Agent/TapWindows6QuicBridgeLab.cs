
using System.Security.Authentication;
using System.Security.Cryptography;

namespace Kermaria.Agent;

/// <summary>
/// LAB_ONLY access-mode Ethernet bridge: an existing TAP device bound to a
/// KVP3 session authenticated over QUIC with TLS 1.3. Tagged VLAN frames are
/// deliberately refused by FrameBridgeLab until a signed trunk policy exists.
/// </summary>
internal static class TapWindows6QuicBridgeLab
{
    private sealed class TapEndpoint : ILabFrameEndpoint, IAsyncDisposable
    {
        private readonly TapWindows6FrameTransport device;
        private readonly byte[] mac;
        public FrameBridgeBinding Binding { get; }

        internal TapEndpoint(FrameBridgeBinding binding, Stream stream, byte[] mac, Func<bool> authorized)
        {
            Binding = binding;
            this.mac = mac.ToArray();
            device = new TapWindows6FrameTransport(stream, authorized, leaveOpen: true);
        }

        public async ValueTask<byte[]?> ReadAsync(CancellationToken token)
        {
            var frame = await device.ReceiveAsync(token).ConfigureAwait(false);
            if (!frame.AsSpan(6, 6).SequenceEqual(mac))
                throw new InvalidDataException("TAP source MAC differs from admitted identity.");
            // Windows can supply short Ethernet payloads such as ARP before
            // hardware padding. The Kermaria access frame carries that padding.
            if (frame.Length < DriverProtocolLab.MinimumFrame)
                Array.Resize(ref frame, DriverProtocolLab.MinimumFrame);
            return frame;
        }

        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token)
        {
            TapWindows6FrameTransport.ValidateFrame(frame.Span);
            // Broadcast and multicast are valid destinations; unicast must target this TAP MAC.
            if ((frame.Span[0] & 1) == 0 && !frame.Span[..6].SequenceEqual(mac))
                throw new InvalidDataException("TAP destination MAC differs from admitted identity.");
            return device.SendAsync(frame, token);
        }

        public ValueTask DisposeAsync() => device.DisposeAsync();
    }

    private sealed class QuicGate(ILabFrameEndpoint inner, FrameBridgeBinding binding, Func<bool> authorized)
        : ILabFrameEndpoint
    {
        public FrameBridgeBinding Binding => binding;
        private void Check()
        {
            if (inner.Binding != binding || !authorized())
                throw new AuthenticationException("Ethernet transport session no longer authorized.");
        }

        public async ValueTask<byte[]?> ReadAsync(CancellationToken token)
        {
            Check();
            var frame = await inner.ReadAsync(token).ConfigureAwait(false);
            Check();
            return frame;
        }

        public async ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token)
        {
            Check();
            await inner.WriteAsync(frame, token).ConfigureAwait(false);
            Check();
        }
    }

    // Both transports supply an established admission bound to the same interface.
    internal static async Task RunBoundAsync(FrameBridgeBinding binding, Stream approvedTapStream,
        ReadOnlyMemory<byte> approvedMac, ILabFrameEndpoint admittedTransport,
        Func<bool> authorization, CancellationToken stop)
    {
        ArgumentNullException.ThrowIfNull(binding);
        ArgumentNullException.ThrowIfNull(admittedTransport);
        ArgumentNullException.ThrowIfNull(authorization);
        if (!binding.Valid || admittedTransport.Binding != binding || approvedMac.Length != 6 ||
            (approvedMac.Span[0] & 1) != 0 || approvedMac.Span.ToArray().All(x => x == 0))
            throw new AuthenticationException("Bound Ethernet session is invalid.");
        if (!authorization()) throw new AuthenticationException("Missing session authorization.");
        var tap = new TapEndpoint(binding, approvedTapStream, approvedMac.ToArray(), authorization);
        var remote = new QuicGate(admittedTransport, binding, authorization);
        // A revoked/expired session must stop even with no Ethernet traffic.
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stop);
        async Task WatchAuthorizationAsync()
        {
            while (true)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(100), lifetime.Token).ConfigureAwait(false);
                if (!authorization())
                    throw new AuthenticationException("Ethernet admission revoked while idle.");
            }
        }
        Task bridge = FrameBridgeLab.RunAsync(binding, tap, remote, lifetime.Token);
        Task watch = WatchAuthorizationAsync();
        var failures = new FrameBridgeFailures();
        try { await await Task.WhenAny(bridge, watch).ConfigureAwait(false); }
        catch (Exception error) { failures.Add(error); }
        finally
        {
            try { lifetime.Cancel(); } catch (Exception error) { failures.Add(error); }
            await failures.DrainAsync(bridge, watch).ConfigureAwait(false);
            try { await tap.DisposeAsync().ConfigureAwait(false); } catch (Exception error) { failures.Add(error); }
        }
        failures.ThrowIfAny();
    }

    internal static async Task RunAsync(LabServiceSettings settings, TapWindows6Binding approved,
        ulong expectedRevision, Func<bool> policyActive, CancellationToken stop)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(approved);
        ArgumentNullException.ThrowIfNull(policyActive);
        approved.Validate();
        if (expectedRevision == 0) throw new AuthenticationException("Signed revision missing.");
        if (!settings.ActiveTrialEnabled || !settings.Profile.Mac.SequenceEqual(Convert.FromHexString(approved.MacHex)))
            throw new AuthenticationException("TAP profile or trial authorization absent.");
        // KVP3 admission and the same binding checks apply to the selected transport.
        using var certificates = LabServiceCertificates.Open(settings);
        var request = new FrameBridgeBinding(Convert.ToHexString(settings.Profile.InstanceId),
            settings.Profile.Organization, settings.Profile.Hub, "pending", 1);
        var options = new QuicTransportOptionsLab(settings.Local, settings.Remote, settings.ServerName,
            certificates.Root, certificates.Client, request, settings.TlsEndpoints);
        await using var quic = await QuicTransportLab.ConnectV3Async(options, stop).ConfigureAwait(false);
        var admission = quic.AdmissionV3 ?? throw new AuthenticationException("KVP3 admission absent.");
        if (quic.Kind is not ("quic_udp" or "tls_tcp") || quic.Binding.Organization != request.Organization ||
            quic.Binding.Hub != request.Hub || quic.Binding.Instance != request.Instance ||
            quic.Binding.Session != Convert.ToHexString(admission.SessionId.Span) ||
            admission.Vlan != settings.Profile.Vlan || admission.Port != settings.Profile.Port ||
            admission.Revision != expectedRevision ||
            !CryptographicOperations.FixedTimeEquals(admission.Mac.Span, Convert.FromHexString(approved.MacHex)))
            throw new AuthenticationException("TAP and KVP3 admission do not match.");

        bool CheckAuthorized()
        {
            if (!policyActive()) return false;
            _ = admission.LeaseTtlNow(SessionLeaseProtocolLab.MaximumTtl);
            return true;
        }
        if (!CheckAuthorized()) throw new AuthenticationException("Policy no longer active.");
        await using var device = TapWindows6NativeDevice.OpenApproved(approved);
        if (device.Luid != settings.Profile.Luid)
            throw new AuthenticationException("TAP LUID differs from approved profile.");
        if (!CheckAuthorized()) throw new AuthenticationException("Policy no longer active.");
        device.SetMediaConnected(true);
        try
        {
            await RunBoundAsync(quic.Binding, device.Frames, Convert.FromHexString(approved.MacHex),
                quic, CheckAuthorized, stop).ConfigureAwait(false);
        }
        finally { device.SetMediaConnected(false); }
    }
}
