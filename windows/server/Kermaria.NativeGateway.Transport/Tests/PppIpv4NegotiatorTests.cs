using System.Net;
using Kermaria.NativeGateway.Transport.Ppp;

static class PppIpv4NegotiatorTests
{
    internal static int Run()
    {
        int count = 0;
        void Check(bool ok, string message)
        {
            if (!ok) throw new Exception(message);
            count++;
        }

        var negotiator = new PppIpv4Negotiator(IPAddress.Parse("10.8.0.1"),
            IPAddress.Parse("10.8.0.2"), IPAddress.Parse("10.8.0.53"));

        var local = negotiator.RequestLocalAddress(42);
        Check(local.SequenceEqual(new byte[] { 1, 42, 0, 10, 3, 6, 10, 8, 0, 1 }), "IPCP local Configure-Request");
        local[0] = 2;
        Check(negotiator.AcknowledgesLocalAddress(local, 42), "IPCP matches exact local Configure-Ack");
        Check(!negotiator.AcknowledgesLocalAddress(local, 41), "IPCP rejects ack for another transaction");
        local[^1] = 9;
        Check(!negotiator.AcknowledgesLocalAddress(local, 42), "IPCP rejects changed local address");

        var zero = negotiator.RespondToPeer([1, 77, 0, 16, 3, 6, 0, 0, 0, 0, 129, 6, 0, 0, 0, 0]);
        Check(zero is { PeerAddressConfirmed: false } &&
            zero.Packet.SequenceEqual(new byte[] { 3, 77, 0, 16, 3, 6, 10, 8, 0, 2, 129, 6, 10, 8, 0, 53 }),
            "IPCP returns only approved peer and DNS addresses");

        var acknowledged = negotiator.RespondToPeer([1, 78, 0, 16, 129, 6, 10, 8, 0, 53, 3, 6, 10, 8, 0, 2, 0]);
        Check(acknowledged is { PeerAddressConfirmed: true } &&
            acknowledged.Packet.SequenceEqual(new byte[] { 2, 78, 0, 16, 129, 6, 10, 8, 0, 53, 3, 6, 10, 8, 0, 2 }),
            "IPCP ACK echoes only declared options in the original order");

        var omitted = negotiator.RespondToPeer([1, 79, 0, 4]);
        Check(omitted is { PeerAddressConfirmed: false } &&
            omitted.Packet.SequenceEqual(new byte[] { 3, 79, 0, 10, 3, 6, 10, 8, 0, 2 }),
            "IPCP does not accept an omitted address");

        var rejected = negotiator.RespondToPeer([1, 80, 0, 14, 3, 6, 0, 0, 0, 0, 2, 4, 0, 45]);
        Check(rejected is { PeerAddressConfirmed: false } &&
            rejected.Packet.SequenceEqual(new byte[] { 4, 80, 0, 8, 2, 4, 0, 45 }),
            "IPCP prefers exact Configure-Reject over correction when option unsupported");

        Check(negotiator.RespondToPeer([1, 81, 0, 16, 3, 6, 10, 8, 0, 2, 3, 6, 10, 8, 0, 3]) is null,
            "IPCP rejects duplicate IP addresses");
        Check(negotiator.RespondToPeer([1, 82, 0, 10, 3, 7, 10, 8, 0, 2]) is null,
            "IPCP drops a truncated option");
        Check(negotiator.RespondToPeer(new byte[513]) is null, "IPCP drops oversized frames");

        var clock = new LeaseClock();
        using (var lease = new PppLeaseNegotiation(Guid.NewGuid(), clock.GetUtcNow().AddSeconds(10),
            negotiator, "recipe-peer"u8, "temporary-fixture-only", clock))
        {
            Check(lease.RequestLocalIpv4(1) is null && !lease.Ipv4Negotiated,
                "PPP prevents IPv4 before successful authentication");
            Check(lease.StartChallenge(10, "recipe-server"u8)[1] == 10,
                "PPP challenge preserves transaction identifier");
            bool duplicateRejected = false;
            try { lease.StartChallenge(11, "recipe-server"u8); }
            catch (InvalidOperationException) { duplicateRejected = true; }
            Check(duplicateRejected, "PPP refuses to replace a live challenge");
            Check(!lease.TryAuthenticate([], out var first) && first.Length == 0 &&
                !lease.TryAuthenticate([], out _) && lease.RequestLocalIpv4(1) is null,
                "PPP consumes a rejected challenge and keeps IPv4 closed");
        }

        using (var lease = new PppLeaseNegotiation(Guid.NewGuid(), clock.GetUtcNow().AddSeconds(10),
            negotiator, "recipe-peer"u8, "temporary-fixture-only", clock))
        {
            _ = lease.StartChallenge(10, "recipe-server"u8);
            clock.UtcNow = clock.UtcNow.AddSeconds(11);
            Check(!lease.TryAuthenticate([], out _) && !lease.Ipv4Negotiated, "PPP expired lease stays closed");
        }

        var revoked = new PppLeaseNegotiation(Guid.NewGuid(), clock.GetUtcNow().AddSeconds(10),
            negotiator, "recipe-peer"u8, "temporary-fixture-only", clock);
        _ = revoked.StartChallenge(10, "recipe-server"u8);
        revoked.Dispose();
        Check(!revoked.TryAuthenticate([], out _) && revoked.RespondToPeerIpv4([1, 1, 0, 4]) is null,
            "PPP revoked lease cannot continue authentication or negotiation");
        return count;
    }

    private sealed class LeaseClock : TimeProvider
    {
        public DateTimeOffset UtcNow { get; set; } = DateTimeOffset.UnixEpoch;
        public override DateTimeOffset GetUtcNow() => UtcNow;
    }
}
