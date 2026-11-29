using System.Buffers.Binary;

namespace Kermaria.NativeGateway.Transport.L2tp;

public enum L2tpLeasePhase { AwaitSccrq, AwaitScccn, AwaitIcrq, AwaitIccn, CallEstablished, Closed }
public enum L2tpControlDisposition { Rejected, Accepted, Duplicate, Closed }
public sealed record L2tpControlResult(L2tpControlDisposition Disposition, byte[]? Reply);

/// <summary>Single-lease, single-call LNS-side bounded control negotiation.</summary>
/// <remarks>The caller binds peerToken to the verified IPsec association, serializes delivery,
/// allocates unique IDs, drives retransmission/timers and closes the lease on expiry or revocation.
/// Only the last exact duplicate is cached; reordering, older duplicates, HELLO, teardown packets,
/// tunnel CHAP, AVP hiding, multiple calls and data sequencing are not implemented. Closed requires
/// caller-managed teardown. This class neither authenticates a peer nor establishes PPP or a
/// reliable transport. PPP LCP and authenticated IPsec must precede PppLeaseNegotiation.</remarks>
public sealed class L2tpLeaseControl
{
    public const int MaxDataPacket = 4096;
    public const int MaxPppPayload = MaxDataPacket - 8;
    private readonly object gate = new();
    private readonly string peerToken;
    private readonly ushort localTunnel, localSession;
    private readonly byte[] hostName;
    private DateTimeOffset expires;
    private readonly TimeProvider clock;
    private ushort peerTunnel, peerSession, nextReceive, nextSend;
    private byte[]? lastRequest, lastReply;
    private L2tpLeasePhase phase;
    public Guid LeaseId { get; }
    public L2tpLeasePhase Phase { get { lock (gate) { Expire(); return phase; } } }

    public L2tpLeaseControl(Guid leaseId, string peerToken, ushort localTunnel, ushort localSession,
        ReadOnlySpan<byte> hostName, DateTimeOffset expires, TimeProvider? clock = null)
    {
        this.clock = clock ?? TimeProvider.System;
        if (leaseId == Guid.Empty || string.IsNullOrWhiteSpace(peerToken) || peerToken.Length > 256 ||
            localTunnel == 0 || localSession == 0 || hostName.Length is < 1 or > 255 || expires <= this.clock.GetUtcNow())
            throw new ArgumentException("Invalid L2TP lease parameters.");
        LeaseId = leaseId; this.peerToken = peerToken; this.localTunnel = localTunnel; this.localSession = localSession;
        this.hostName = hostName.ToArray(); this.expires = expires;
    }

    public void Close() { lock (gate) { phase = L2tpLeasePhase.Closed; lastRequest = lastReply = null; } }
    internal void UpdateDeadline(DateTimeOffset deadline)
    {
        lock (gate)
        {
            Expire();
            if (phase != L2tpLeasePhase.CallEstablished || deadline <= clock.GetUtcNow())
                throw new UnauthorizedAccessException("A closed or expired L2TP call cannot be renewed.");
            expires = deadline;
        }
    }
    private void Expire() { if (clock.GetUtcNow() >= expires) { phase = L2tpLeasePhase.Closed; lastRequest = lastReply = null; } }

    /// <summary>Extracts an opaque PPP frame from an unsequenced data packet for this established lease.
    /// The caller supplies the token derived from the already authenticated IPsec association.</summary>
    public bool TryReceivePpp(string peer, ReadOnlySpan<byte> wire, out byte[] payload)
    {
        lock (gate)
        {
            payload = [];
            Expire();
            if (phase != L2tpLeasePhase.CallEstablished || !string.Equals(peerToken, peer, StringComparison.Ordinal) ||
                wire.Length is < 7 or > MaxDataPacket) return false;
            ushort flags = BinaryPrimitives.ReadUInt16BigEndian(wire);
            // Data (T=0), no sequence (S=0), version 2. Reserved bits are ignored as RFC 2661 requires.
            if ((flags & 0x880f) != 0x0002) return false;
            int pos = 2;
            if ((flags & 0x4000) != 0)
            {
                if (wire.Length < 8 || BinaryPrimitives.ReadUInt16BigEndian(wire[pos..]) != wire.Length) return false;
                pos += 2;
            }
            if (wire.Length - pos < 4 || BinaryPrimitives.ReadUInt16BigEndian(wire[pos..]) != localTunnel ||
                BinaryPrimitives.ReadUInt16BigEndian(wire[(pos + 2)..]) != localSession) return false;
            pos += 4;
            if ((flags & 0x0200) != 0)
            {
                if (wire.Length - pos < 2) return false;
                int padding = BinaryPrimitives.ReadUInt16BigEndian(wire[pos..]); pos += 2;
                if (padding > wire.Length - pos) return false;
                pos += padding;
            }
            int size = wire.Length - pos;
            if (size is < 1 or > MaxPppPayload) return false;
            payload = wire[pos..].ToArray();
            return true;
        }
    }

    /// <summary>Encodes an opaque PPP frame using the peer-assigned tunnel and session IDs.</summary>
    public bool TrySendPpp(string peer, ReadOnlySpan<byte> payload, out byte[] wire)
    {
        lock (gate)
        {
            wire = [];
            Expire();
            if (phase != L2tpLeasePhase.CallEstablished || !string.Equals(peerToken, peer, StringComparison.Ordinal) ||
                payload.Length is < 1 or > MaxPppPayload) return false;
            wire = new byte[8 + payload.Length];
            BinaryPrimitives.WriteUInt16BigEndian(wire, 0x4002); // Data, length present, no sequencing.
            BinaryPrimitives.WriteUInt16BigEndian(wire.AsSpan(2), (ushort)wire.Length);
            BinaryPrimitives.WriteUInt16BigEndian(wire.AsSpan(4), peerTunnel);
            BinaryPrimitives.WriteUInt16BigEndian(wire.AsSpan(6), peerSession);
            payload.CopyTo(wire.AsSpan(8));
            return true;
        }
    }

    public L2tpControlResult Process(string peer, ReadOnlySpan<byte> wire)
    {
        lock (gate)
        {
            Expire();
            if (phase == L2tpLeasePhase.Closed) return new(L2tpControlDisposition.Closed, null);
            if (!string.Equals(peerToken, peer, StringComparison.Ordinal)) return Reject();
            L2tpControlPacket p;
            try { p = L2tpControlCodec.Parse(wire); }
            catch (FormatException) { return Reject(); }
            catch (NotSupportedException)
            {
                // Do not let an attribute in a packet for another tunnel close this lease.
                ushort expectedTunnelId = phase == L2tpLeasePhase.AwaitSccrq ? (ushort)0 : localTunnel;
                ushort expectedSessionId = phase == L2tpLeasePhase.AwaitIccn ? localSession : (ushort)0;
                return wire.Length >= 12 && BinaryPrimitives.ReadUInt16BigEndian(wire[4..]) == expectedTunnelId &&
                    BinaryPrimitives.ReadUInt16BigEndian(wire[6..]) == expectedSessionId &&
                    BinaryPrimitives.ReadUInt16BigEndian(wire[8..]) == nextReceive &&
                    BinaryPrimitives.ReadUInt16BigEndian(wire[10..]) == nextSend ? Terminate() : Reject();
            }
            if (lastRequest is not null && wire.SequenceEqual(lastRequest))
                return new(L2tpControlDisposition.Duplicate, lastReply?.ToArray());
            if (p.Ns != nextReceive || p.Nr != nextSend) return Reject();
            if (p.Avps.Count == 0)
            {
                if (phase == L2tpLeasePhase.AwaitSccrq || p.TunnelId != localTunnel || p.SessionId != 0) return Reject();
                return new(L2tpControlDisposition.Accepted, null); // ZLB consumes no sequence number.
            }
            ushort expectedSession = phase == L2tpLeasePhase.AwaitIccn ? localSession : (ushort)0;
            ushort expectedTunnel = phase == L2tpLeasePhase.AwaitSccrq ? (ushort)0 : localTunnel;
            if (p.TunnelId != expectedTunnel || p.SessionId != expectedSession) return Reject();

            ushort requiredType = phase switch { L2tpLeasePhase.AwaitSccrq => 1, L2tpLeasePhase.AwaitScccn => 3,
                L2tpLeasePhase.AwaitIcrq => 10, L2tpLeasePhase.AwaitIccn => 12, _ => 0 };
            if (requiredType == 0) return Reject();
            ushort messageType = Read16(p.Avps[0]); // Codec validates the Message Type AVP layout.
            if (messageType is not (1 or 2 or 3 or 4 or 6 or 7 or 8 or 9 or 10 or 11 or 12 or 14 or 15 or 16))
                return Terminate();
            Dictionary<ushort, L2tpAvp> known;
            try { known = Validate(p.Avps, requiredType); }
            catch (FormatException) { return Reject(); }
            catch (NotSupportedException) { return Terminate(); }

            byte[] reply;
            ushort ack = unchecked((ushort)(nextReceive + 1));
            if (requiredType == 1)
            {
                if (!Has(known, 2, 3, 7, 9) || Read16(known[2]) != 0x0100 || Read16(known[9]) == 0 ||
                    (Read32(known[3]) & 3) == 0) return Reject();
                peerTunnel = Read16(known[9]);
                reply = Reply(peerTunnel, 0, nextSend, ack, Avp16(0, 2), Avp16(2, 0x0100), Avp32(3, 3),
                    new(true, false, 0, 7, hostName.ToArray()), Avp16(9, localTunnel), Avp16(10, 1));
                nextSend++; phase = L2tpLeasePhase.AwaitScccn;
            }
            else if (requiredType == 3)
            {
                reply = Reply(peerTunnel, 0, nextSend, ack); phase = L2tpLeasePhase.AwaitIcrq;
            }
            else if (requiredType == 10)
            {
                if (!Has(known, 14, 15) || Read16(known[14]) == 0) return Reject();
                peerSession = Read16(known[14]);
                reply = Reply(peerTunnel, peerSession, nextSend, ack, Avp16(0, 11), Avp16(14, localSession));
                nextSend++; phase = L2tpLeasePhase.AwaitIccn;
            }
            else
            {
                if (!Has(known, 19, 24) || Read32(known[24]) == 0 || Read32(known[19]) is not (1 or 2)) return Reject();
                reply = Reply(peerTunnel, peerSession, nextSend, ack); phase = L2tpLeasePhase.CallEstablished;
            }
            nextReceive = ack; lastRequest = wire.ToArray(); lastReply = reply.ToArray();
            return new(L2tpControlDisposition.Accepted, reply);
        }
    }

    private static Dictionary<ushort, L2tpAvp> Validate(IReadOnlyList<L2tpAvp> avps, ushort type)
    {
        var result = new Dictionary<ushort, L2tpAvp>();
        if (avps.Count == 0 || avps[0].Vendor != 0 || avps[0].Type != 0 || !avps[0].Mandatory || avps[0].Hidden ||
            avps[0].Value.Length != 2 || Read16(avps[0]) != type) throw new FormatException("Message type invalid.");
        foreach (var a in avps)
        {
            // Only explicitly understood AVPs are processed. Unknown optional AVPs are ignored.
            bool supported = a.Vendor == 0 && (a.Type == 0 || type switch
            {
                1 => a.Type is 2 or 3 or 4 or 5 or 6 or 7 or 8 or 9 or 10,
                3 => false,
                10 => a.Type is 14 or 15 or 18 or 21 or 22 or 23 or 25,
                12 => a.Type is 19 or 24 or 38,
                _ => false
            });
            if (!supported || a.Hidden)
            {
                if (a.Mandatory) throw new NotSupportedException("Unsupported mandatory or hidden AVP.");
                // A tunnel Challenge cannot be silently ignored even if incorrectly marked optional.
                if (a.Vendor == 0 && a.Type is 11 or 13) throw new NotSupportedException("Tunnel challenge unsupported.");
                continue;
            }
            if (!result.TryAdd(a.Type, a)) throw new FormatException("Duplicate AVP.");
            bool requiredBit = a.Type is 0 or 2 or 3 or 4 or 7 or 9 or 10 or 14 or 15 or 18 or 19 or 21 or 22 or 23 or 24;
            if (a.Mandatory != requiredBit) throw new FormatException("Incorrect AVP M bit.");
            bool validLength = a.Type switch
            {
                0 or 2 or 6 or 9 or 10 or 14 => a.Value.Length == 2,
                3 or 4 or 15 or 18 or 19 or 24 or 25 or 38 => a.Value.Length == 4,
                5 => a.Value.Length == 8,
                7 => a.Value.Length is >= 1 and <= 255,
                8 or 21 or 22 or 23 => a.Value.Length <= 255,
                _ => false
            };
            if (!validLength) throw new FormatException("Invalid AVP value length.");
            if (a.Type == 10 && Read16(a) == 0) throw new FormatException("Invalid receive window.");
        }
        return result;
    }

    private static bool Has(Dictionary<ushort, L2tpAvp> a, params ushort[] ids) => ids.All(a.ContainsKey);
    private static ushort Read16(L2tpAvp a) => BinaryPrimitives.ReadUInt16BigEndian(a.Value);
    private static uint Read32(L2tpAvp a) => BinaryPrimitives.ReadUInt32BigEndian(a.Value);
    private static L2tpAvp Avp16(ushort type, ushort value) { byte[] b = new byte[2]; BinaryPrimitives.WriteUInt16BigEndian(b, value); return new(true, false, 0, type, b); }
    private static L2tpAvp Avp32(ushort type, uint value) { byte[] b = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(b, value); return new(true, false, 0, type, b); }
    private static byte[] Reply(ushort tunnel, ushort session, ushort ns, ushort nr, params L2tpAvp[] avps) => L2tpControlCodec.Encode(new(tunnel, session, ns, nr, avps));
    private static L2tpControlResult Reject() => new(L2tpControlDisposition.Rejected, null);
    private L2tpControlResult Terminate() { phase = L2tpLeasePhase.Closed; lastRequest = lastReply = null; return new(L2tpControlDisposition.Closed, null); }
}
