using System.Net;
using Kermaria.NativeGateway.Transport.Ppp;

namespace Kermaria.NativeGateway.Transport.L2tp;

public sealed record L2tpPppResult(bool Accepted, IReadOnlyList<byte[]> Replies, byte[]? Ipv4Packet);

/// <summary>Owns one L2TP call and its LCP, MS-CHAPv2 and IPCP negotiation.</summary>
/// <remarks>The caller must attest the IPsec association, map the token to that association on every
/// packet, enforce its lifetime and revoke this object when attestation is lost. This class cannot
/// verify IPsec or enforce WFP. Control retransmissions, PPP timers, encryption and transport are external.
/// This bounded subset accepts uncompressed FF 03 + two-byte PPP protocol frames only.</remarks>
public sealed class L2tpPppCoordinator : IDisposable
{
    private enum Phase { Tunnel, Lcp, Authentication, Ipcp, Closed }
    private readonly object gate = new();
    private readonly L2tpLeaseControl l2tp;
    private readonly PppLeaseNegotiation ppp;
    private readonly string peer;
    private readonly byte[] serverName;
    private readonly TimeProvider clock;
    private DateTimeOffset expires;
    private PppLcpNegotiator? lcp;
    private Phase phase;
    private bool started;
    private readonly byte challengeId, ipcpId;

    public L2tpPppCoordinator(Guid leaseId, string attestedPeerToken, ushort localTunnel, ushort localSession,
        ReadOnlySpan<byte> serverName, DateTimeOffset expires, IPAddress localAddress, IPAddress peerAddress,
        ReadOnlySpan<byte> expectedIdentity, ReadOnlySpan<char> temporaryPassword,
        byte challengeId, byte ipcpId, IPAddress? dns = null, TimeProvider? clock = null)
    {
        if (!ValidChapName(serverName) || !ValidChapName(expectedIdentity))
            throw new ArgumentException("MS-CHAPv2 names must be bounded printable ASCII without spaces.");
        this.clock = clock ?? TimeProvider.System; this.expires = expires; peer = attestedPeerToken;
        l2tp = new L2tpLeaseControl(leaseId, peer, localTunnel, localSession, serverName, expires, this.clock);
        ppp = new PppLeaseNegotiation(leaseId, expires, new PppIpv4Negotiator(localAddress, peerAddress, dns), expectedIdentity, temporaryPassword, this.clock);
        this.serverName = serverName.ToArray(); this.challengeId = challengeId; this.ipcpId = ipcpId;
    }

    /// <summary>True only after all local and peer acknowledgements, and while this lease is live.</summary>
    public bool DataOpen { get { lock (gate) return Live() && phase == Phase.Ipcp && ppp.Ipv4Negotiated; } }
    public Guid LeaseId => l2tp.LeaseId;

    public void UpdateDeadline(DateTimeOffset deadline)
    {
        lock (gate)
        {
            if (!Live() || phase != Phase.Ipcp || !ppp.Ipv4Negotiated || deadline <= clock.GetUtcNow())
                throw new UnauthorizedAccessException("An established live L2TP lease is required.");
            try
            {
                l2tp.UpdateDeadline(deadline);
                ppp.UpdateDeadline(deadline);
                expires = deadline;
            }
            catch { DisposeCore(); throw; }
        }
    }

    public L2tpControlResult ProcessControl(string peerToken, ReadOnlySpan<byte> packet)
    {
        lock (gate)
        {
            if (!Live()) return new(L2tpControlDisposition.Closed, null);
            var result = l2tp.Process(peerToken, packet);
            if (result.Disposition == L2tpControlDisposition.Closed) DisposeCore();
            else if (l2tp.Phase == L2tpLeasePhase.CallEstablished && phase == Phase.Tunnel) phase = Phase.Lcp;
            return result;
        }
    }

    public bool TryStartLcp(string peerToken, byte identifier, out byte[] wire)
    {
        lock (gate)
        {
            wire = [];
            if (!Live() || phase != Phase.Lcp || started || !string.Equals(peer, peerToken, StringComparison.Ordinal)) return false;
            lcp = new PppLcpNegotiator(identifier);
            if (!Wrap(peerToken, 0xc021, lcp.LocalRequest(), out wire)) return false;
            started = true; return true;
        }
    }

    /// <summary>Returns zero or more control replies and, only after IPCP, an inbound IPv4 packet.</summary>
    public L2tpPppResult ProcessData(string peerToken, ReadOnlySpan<byte> wire)
    {
        lock (gate)
        {
            if (!Live() || !l2tp.TryReceivePpp(peerToken, wire, out byte[] frame) || frame.Length < 5 ||
                frame[0] != 0xff || frame[1] != 0x03) return Denied();
            ushort protocol = (ushort)(frame[2] << 8 | frame[3]);
            ReadOnlySpan<byte> body = frame.AsSpan(4);
            if (body.Length > 1500) return Denied();
            var replies = new List<byte[]>(2);
            if (protocol == 0xc021)
            {
                // Renegotiation and teardown must not leave an authenticated data path open.
                if (phase != Phase.Lcp) { DisposeCore(); return Denied(); }
                if (!started || lcp is null || !lcp.TryProcess(body, out var response)) return Denied();
                if (lcp.IsClosed) { DisposeCore(); return Denied(); }
                if (response is not null && !AddReply(replies, peerToken, protocol, response)) { DisposeCore(); return Denied(); }
                if (lcp.IsOpen)
                {
                    byte[] challenge = ppp.StartChallenge(challengeId, serverName);
                    if (!AddReply(replies, peerToken, 0xc223, challenge)) { DisposeCore(); return Denied(); }
                    phase = Phase.Authentication;
                }
                return new(true, replies, null);
            }
            if (protocol == 0xc223 && phase == Phase.Authentication)
            {
                byte[] success;
                try { if (!ppp.TryAuthenticate(body, out success)) { DisposeCore(); return Denied(); } }
                catch { DisposeCore(); throw; }
                if (!AddReply(replies, peerToken, 0xc223, success)) { DisposeCore(); return Denied(); }
                byte[]? local = ppp.RequestLocalIpv4(ipcpId);
                if (local is null || !AddReply(replies, peerToken, 0x8021, local)) { DisposeCore(); return Denied(); }
                phase = Phase.Ipcp; return new(true, replies, null);
            }
            if (protocol == 0x8021 && phase == Phase.Ipcp && body.Length >= 4)
            {
                if (body[0] == 1)
                {
                    var result = ppp.RespondToPeerIpv4(body);
                    if (result is null || !AddReply(replies, peerToken, 0x8021, result.Packet)) return Denied();
                    return new(true, replies, null);
                }
                if (body[0] == 2 && ppp.AcceptLocalIpv4Ack(body)) return new(true, replies, null);
                return Denied();
            }
            if (protocol == 0x0021 && phase == Phase.Ipcp && ppp.Ipv4Negotiated)
                return new(true, replies, body.ToArray());
            return Denied();
        }
    }

    public bool TrySendIpv4(string peerToken, ReadOnlySpan<byte> packet, out byte[] wire)
    {
        lock (gate)
        {
            wire = [];
            return Live() && phase == Phase.Ipcp && ppp.Ipv4Negotiated && packet.Length is >= 1 and <= 1500 &&
                Wrap(peerToken, 0x0021, packet, out wire);
        }
    }

    public void Dispose() { lock (gate) DisposeCore(); }
    private void DisposeCore() { phase = Phase.Closed; l2tp.Close(); ppp.Dispose(); }
    private bool Live() { if (phase == Phase.Closed) return false; if (clock.GetUtcNow() < expires) return true; DisposeCore(); return false; }
    private bool AddReply(List<byte[]> replies, string peerToken, ushort protocol, ReadOnlySpan<byte> body)
    { if (!Wrap(peerToken, protocol, body, out byte[] wire)) return false; replies.Add(wire); return true; }
    private bool Wrap(string peerToken, ushort protocol, ReadOnlySpan<byte> body, out byte[] wire)
    {
        byte[] frame = new byte[4 + body.Length]; frame[0] = 0xff; frame[1] = 3; frame[2] = (byte)(protocol >> 8); frame[3] = (byte)protocol;
        body.CopyTo(frame.AsSpan(4)); return l2tp.TrySendPpp(peerToken, frame, out wire);
    }
    private static L2tpPppResult Denied() => new(false, [], null);
    private static bool ValidChapName(ReadOnlySpan<byte> name)
    {
        if (name.Length is < 1 or > MsChapV2.MaxNameBytes) return false;
        foreach (byte b in name) if (b is < 0x21 or > 0x7e) return false;
        return true;
    }
}
