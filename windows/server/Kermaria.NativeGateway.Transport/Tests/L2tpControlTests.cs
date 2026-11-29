using System.Buffers.Binary;
using Kermaria.NativeGateway.Transport.L2tp;

internal static class L2tpControlTests
{
    internal static int Run()
    {
        int n = 0;
        void Check(bool ok, string message) { if (!ok) throw new Exception("L2TP: " + message); n++; }
        L2tpAvp A16(ushort type, ushort value, bool mandatory = true) { var b = new byte[2]; BinaryPrimitives.WriteUInt16BigEndian(b, value); return new(mandatory, false, 0, type, b); }
        L2tpAvp A32(ushort type, uint value, bool mandatory = true) { var b = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(b, value); return new(mandatory, false, 0, type, b); }
        byte[] Packet(ushort tid, ushort sid, ushort ns, ushort nr, params L2tpAvp[] avps) => L2tpControlCodec.Encode(new(tid, sid, ns, nr, avps));
        L2tpLeaseControl New() => new(Guid.NewGuid(), "association-1", 100, 200, "server"u8, DateTimeOffset.UtcNow.AddMinutes(1));
        L2tpAvp[] Start() => [A16(0, 1), A16(2, 0x0100), A32(3, 3), new(true, false, 0, 7, "client"u8.ToArray()), A16(9, 300)];
        byte[] Sccrq() => Packet(0, 0, 0, 0, Start());
        var s = New();
        byte[] inbound = Convert.FromHexString("4002000C006400C8FF03C021");
        Check(!s.TryReceivePpp("association-1", inbound, out var beforeReceive) && beforeReceive.Length == 0 &&
            !s.TrySendPpp("association-1", "ppp"u8, out var beforeSend) && beforeSend.Length == 0, "data refused before call");
        var first = s.Process("association-1", Sccrq());
        Check(first.Disposition == L2tpControlDisposition.Accepted && first.Reply is not null, "SCCRQ accepted");
        var sccrp = L2tpControlCodec.Parse(first.Reply!);
        Check(sccrp.TunnelId == 300 && sccrp.SessionId == 0 && sccrp.Ns == 0 && sccrp.Nr == 1, "SCCRP header");
        Check(sccrp.Avps.Select(a => a.Type).SequenceEqual(new ushort[] { 0, 2, 3, 7, 9, 10 }) &&
            BinaryPrimitives.ReadUInt16BigEndian(sccrp.Avps[0].Value) == 2 && BinaryPrimitives.ReadUInt16BigEndian(sccrp.Avps[4].Value) == 100 &&
            BinaryPrimitives.ReadUInt16BigEndian(sccrp.Avps[5].Value) == 1, "SCCRP attributes and receive window");
        var duplicate = s.Process("association-1", Sccrq());
        Check(duplicate.Disposition == L2tpControlDisposition.Duplicate && duplicate.Reply!.SequenceEqual(first.Reply!), "duplicate replays response");
        Check(s.Process("other", Sccrq()).Disposition == L2tpControlDisposition.Rejected && s.Phase == L2tpLeasePhase.AwaitScccn, "peer isolation");
        Check(s.Process("association-1", Packet(101, 0, 1, 1, A16(0, 3))).Disposition == L2tpControlDisposition.Rejected, "wrong tunnel");
        Check(s.Process("association-1", Packet(100, 4, 1, 1, A16(0, 3))).Disposition == L2tpControlDisposition.Rejected, "wrong session");
        Check(s.Process("association-1", Packet(100, 0, 2, 1, A16(0, 3))).Disposition == L2tpControlDisposition.Rejected, "wrong Ns");
        Check(s.Process("association-1", Packet(100, 0, 1, 0, A16(0, 3))).Disposition == L2tpControlDisposition.Rejected, "unacknowledged SCCRP");
        var c = s.Process("association-1", Packet(100, 0, 1, 1, A16(0, 3)));
        var z = L2tpControlCodec.Parse(c.Reply!);
        Check(c.Disposition == L2tpControlDisposition.Accepted && z.Avps.Count == 0 && z.Ns == 1 && z.Nr == 2 && z.TunnelId == 300, "SCCCN ZLB");
        var icrq = Packet(100, 0, 2, 1, A16(0, 10), A16(14, 400), A32(15, 1234));
        foreach (var bad in new[] { Packet(100, 0, 2, 1, A16(0, 10), A16(14, 400)),
            Packet(100, 0, 2, 1, A16(0, 10), A16(14, 0), A32(15, 1234)),
            Packet(100, 5, 2, 1, A16(0, 10), A16(14, 400), A32(15, 1234)) })
            Check(s.Process("association-1", bad).Disposition == L2tpControlDisposition.Rejected && s.Phase == L2tpLeasePhase.AwaitIcrq, "invalid ICRQ");
        var call = s.Process("association-1", icrq); var icrp = L2tpControlCodec.Parse(call.Reply!);
        Check(call.Disposition == L2tpControlDisposition.Accepted && icrp.TunnelId == 300 && icrp.SessionId == 400 && icrp.Ns == 1 && icrp.Nr == 3 &&
            icrp.Avps.Count == 2 && BinaryPrimitives.ReadUInt16BigEndian(icrp.Avps[0].Value) == 11 && BinaryPrimitives.ReadUInt16BigEndian(icrp.Avps[1].Value) == 200, "ICRP peer IDs and assigned local ID");
        var iccn = Packet(100, 200, 3, 2, A16(0, 12), A32(24, 1000000), A32(19, 1));
        foreach (var bad in new[] { Packet(100, 400, 3, 2, A16(0, 12), A32(24, 1000000), A32(19, 1)),
            Packet(100, 200, 3, 2, A16(0, 12), A32(24, 1000000)),
            Packet(100, 200, 3, 2, A16(0, 12), A32(24, 1000000), A32(19, 4)) })
            Check(s.Process("association-1", bad).Disposition == L2tpControlDisposition.Rejected && s.Phase == L2tpLeasePhase.AwaitIccn, "invalid ICCN");
        var connected = s.Process("association-1", iccn); z = L2tpControlCodec.Parse(connected.Reply!);
        Check(s.Phase == L2tpLeasePhase.CallEstablished && z.TunnelId == 300 && z.SessionId == 400 && z.Ns == 2 && z.Nr == 4 && z.Avps.Count == 0, "ICCN establishes call and ZLB");
        Check(s.Process("association-1", iccn).Disposition == L2tpControlDisposition.Duplicate, "ICCN duplicate");
        Check(s.TryReceivePpp("association-1", inbound, out byte[] ppp) && ppp.SequenceEqual(Convert.FromHexString("FF03C021")), "receive data payload");
        Check(s.TrySendPpp("association-1", ppp, out byte[] outgoing) && outgoing.SequenceEqual(Convert.FromHexString("4002000C012C0190FF03C021")), "send uses peer-assigned IDs");
        Check(!s.TryReceivePpp("association-1", outgoing, out _) && !s.TryReceivePpp("other", inbound, out _) &&
            !s.TrySendPpp("other", ppp, out _), "directional IDs and peer token");
        Check(!s.TryReceivePpp("association-1", Convert.FromHexString("4002000C006400C9FF03C021"), out _), "wrong inbound session");
        Check(!s.TryReceivePpp("association-1", Convert.FromHexString("4002000C006500C8FF03C021"), out _), "wrong inbound tunnel");
        Check(s.TryReceivePpp("association-1", Convert.FromHexString("0002006400C8FF03C021"), out var noLength) && noLength.SequenceEqual(ppp), "optional length omitted");
        Check(s.TryReceivePpp("association-1", Convert.FromHexString("42020010006400C80002AABBFF03C021"), out var padded) && padded.SequenceEqual(ppp), "bounded offset padding");
        Check(s.TryReceivePpp("association-1", Convert.FromHexString("4102000C006400C8FF03C021"), out _), "priority bit accepted");
        foreach (var bad in new[] { "4802000C006400C8FF03C021", "C002000C006400C8FF03C021", "4001000C006400C8FF03C021",
            "4002000B006400C8FF03C021", "4202000C006400C80003FF03", "40020008006400C8", "4002000C006400C8FF03C02100" })
            Check(!s.TryReceivePpp("association-1", Convert.FromHexString(bad), out var noPayload) && noPayload.Length == 0, "invalid data packet " + bad);
        for (int i = 0; i < inbound.Length; i++) Check(!s.TryReceivePpp("association-1", inbound.AsSpan(0, i), out _), "data truncation " + i);
        Check(!s.TrySendPpp("association-1", [], out _) && !s.TrySendPpp("association-1", new byte[L2tpLeaseControl.MaxPppPayload + 1], out _), "send payload bounds");
        Check(s.TrySendPpp("association-1", new byte[L2tpLeaseControl.MaxPppPayload], out byte[] maxWire) && maxWire.Length == L2tpLeaseControl.MaxDataPacket, "maximum outgoing payload");
        BinaryPrimitives.WriteUInt16BigEndian(maxWire.AsSpan(4), 100);
        BinaryPrimitives.WriteUInt16BigEndian(maxWire.AsSpan(6), 200);
        Check(s.TryReceivePpp("association-1", maxWire, out var maxPayload) && maxPayload.Length == L2tpLeaseControl.MaxPppPayload, "maximum incoming payload");
        Check(!s.TryReceivePpp("association-1", new byte[L2tpLeaseControl.MaxDataPacket + 1], out _), "receive packet bound");
        s.Close(); Check(s.Process("association-1", iccn).Disposition == L2tpControlDisposition.Closed, "revoked lease");
        Check(!s.TryReceivePpp("association-1", inbound, out _) && !s.TrySendPpp("association-1", ppp, out _), "revoked data path");

        var invalid = New();
        foreach (var bad in new[] {
            Packet(1, 0, 0, 0, Start()), Packet(0, 1, 0, 0, Start()), Packet(0, 0, 1, 0, Start()),
            Packet(0, 0, 0, 1, Start()), Packet(0, 0, 0, 0, A16(0, 1)),
            Packet(0, 0, 0, 0, A16(0, 1), A16(2, 0x0200), A32(3, 3), new(true, false, 0, 7, "client"u8.ToArray()), A16(9, 300)),
            Packet(0, 0, 0, 0, [.. Start(), A16(9, 301)]),
            Packet(0, 0, 0, 0, [.. Start(), new L2tpAvp(true, false, 0, 10, [0, 0])]),
            Packet(0, 0, 0, 0, [.. Start().Skip(1), A16(0, 1)]) })
            Check(invalid.Process("association-1", bad).Disposition == L2tpControlDisposition.Rejected && invalid.Phase == L2tpLeasePhase.AwaitSccrq, "invalid SCCRQ");
        byte[] good = Sccrq();
        for (int i = 0; i < good.Length; i++) Check(invalid.Process("association-1", good.AsSpan(0, i)).Disposition == L2tpControlDisposition.Rejected, "truncated at " + i);
        foreach (var pos in new[] { 0, 1, 2, 3, 12, 13 })
        {
            var bad = good.ToArray(); bad[pos] ^= (byte)(pos == 1 ? 1 : 0x40);
            Check(invalid.Process("association-1", bad).Disposition == L2tpControlDisposition.Rejected, "bad header or first AVP at " + pos);
        }
        var reservedHeader = good.ToArray(); reservedHeader[1] |= 0x40;
        Check(New().Process("association-1", reservedHeader).Disposition == L2tpControlDisposition.Accepted, "reserved header bit ignored");
        var unknown = New();
        Check(unknown.Process("association-1", Packet(0, 0, 0, 0, [.. Start(), new L2tpAvp(true, false, 45, 99, [])])).Disposition == L2tpControlDisposition.Closed, "unknown mandatory closes");
        var unknownMessage = New();
        Check(unknownMessage.Process("association-1", Packet(0, 0, 0, 0, A16(0, 99))).Disposition == L2tpControlDisposition.Closed, "unknown mandatory message closes");
        var wrongTunnel = New();
        var reservedAvp = Packet(123, 0, 0, 0, [.. Start(), new L2tpAvp(true, false, 0, 9, [0, 1])]);
        reservedAvp[^8] |= 0x04;
        Check(wrongTunnel.Process("association-1", reservedAvp).Disposition == L2tpControlDisposition.Rejected && wrongTunnel.Phase == L2tpLeasePhase.AwaitSccrq, "wrong tunnel cannot terminate lease");
        var hidden = New();
        Check(hidden.Process("association-1", Packet(0, 0, 0, 0, [.. Start(), new L2tpAvp(true, true, 0, 11, [1])])).Disposition == L2tpControlDisposition.Closed, "hidden mandatory closes");
        var optional = New();
        Check(optional.Process("association-1", Packet(0, 0, 0, 0, [.. Start(), new L2tpAvp(false, false, 55, 99, [1])])).Disposition == L2tpControlDisposition.Accepted, "unknown optional ignored");
        var challenge = New();
        Check(challenge.Process("association-1", Packet(0, 0, 0, 0, [.. Start(), new L2tpAvp(false, false, 0, 11, [1])])).Disposition == L2tpControlDisposition.Closed, "challenge cannot be ignored");
        var excess = new List<L2tpAvp>(Start());
        for (int i = 0; i < 60; i++) excess.Add(new(false, false, 55, 99, []));
        bool tooMany = false; try { L2tpControlCodec.Encode(new(0, 0, 0, 0, excess)); } catch (ArgumentException) { tooMany = true; } Check(tooMany, "AVP count bound");
        bool tooLarge = false; try { L2tpControlCodec.Parse(new byte[4097]); } catch (FormatException) { tooLarge = true; } Check(tooLarge, "packet bound");
        var time = new FakeTime();
        var expiring = new L2tpLeaseControl(Guid.NewGuid(), "association-1", 100, 200, "server"u8, time.GetUtcNow().AddSeconds(1), time);
        Check(expiring.Process("association-1", Sccrq()).Disposition == L2tpControlDisposition.Accepted &&
            expiring.Process("association-1", Packet(100, 0, 1, 1, A16(0, 3))).Disposition == L2tpControlDisposition.Accepted &&
            expiring.Process("association-1", icrq).Disposition == L2tpControlDisposition.Accepted &&
            expiring.Process("association-1", iccn).Disposition == L2tpControlDisposition.Accepted, "expiring call established");
        time.Advance(TimeSpan.FromSeconds(1));
        Check(!expiring.TryReceivePpp("association-1", inbound, out _) && !expiring.TrySendPpp("association-1", ppp, out _) &&
            expiring.Process("association-1", Sccrq()).Disposition == L2tpControlDisposition.Closed, "expired lease data refused");
        foreach (bool mandatory in new[] { false, true })
        {
            var seq = New();
            seq.Process("association-1", Sccrq()); seq.Process("association-1", Packet(100, 0, 1, 1, A16(0, 3))); seq.Process("association-1", icrq);
            var seqCall = Packet(100, 200, 3, 2, A16(0, 12), A32(24, 1000000), A32(19, 1), new(mandatory, false, 0, 39, []));
            Check(seq.Process("association-1", seqCall).Disposition == L2tpControlDisposition.Closed &&
                !seq.TryReceivePpp("association-1", inbound, out _), "sequencing AVP refused");
        }
        var seqReserved = New();
        seqReserved.Process("association-1", Sccrq()); seqReserved.Process("association-1", Packet(100, 0, 1, 1, A16(0, 3))); seqReserved.Process("association-1", icrq);
        var seqReservedPacket = Packet(100, 200, 3, 2, A16(0, 12), A32(24, 1000000), A32(19, 1), new(false, false, 0, 39, []));
        seqReservedPacket[^6] |= 0x04;
        Check(seqReserved.Process("association-1", seqReservedPacket).Disposition == L2tpControlDisposition.Closed, "sequencing AVP reserved bit refused");
        return n;
    }

    private sealed class FakeTime : TimeProvider
    {
        private DateTimeOffset now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => now;
        public void Advance(TimeSpan duration) => now += duration;
    }
}
