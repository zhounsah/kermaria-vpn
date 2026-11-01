using System.Buffers.Binary;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Kermaria.Agent;

internal static class QuicAdmissionV3LabTests
{
    private static void Check(bool value, string reason) { if (!value) throw new Exception(reason); }
    private static void Reject(Action action)
    {
        try { action(); } catch (AuthenticationException) { return; }
        throw new Exception("Invalid KVP3 response accepted");
    }
    internal static void Run()
    {
        var nonce = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
        var certificate = Enumerable.Range(1, 70).Select(i => (byte)i).ToArray();
        var request = QuicAdmissionV3Lab.Request("org-a", "hub", nonce);
        Check(request.Length == 32 && request.AsSpan(0, 8).SequenceEqual("KVP3\0\u0003\u0005\u0003"u8) &&
              request.AsSpan(8, 16).SequenceEqual(nonce) &&
              request.AsSpan(24).SequenceEqual("org-ahub"u8), "KVP3 request wire");
        var response = new byte[102];
        "KVA3"u8.CopyTo(response); response[4] = 3; response[5] = 1;
        nonce.CopyTo(response, 8);
        new byte[] { 2, 0, 0, 0, 0, 1 }.CopyTo(response, 24);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(30), 10);
        BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(32), 7);
        BinaryPrimitives.WriteUInt64BigEndian(response.AsSpan(36), 9);
        var future = checked((ulong)DateTimeOffset.UtcNow.AddMinutes(10).ToUnixTimeSeconds());
        BinaryPrimitives.WriteUInt64BigEndian(response.AsSpan(44), future);
        Enumerable.Range(1, 16).Select(i => (byte)(i + 20)).ToArray().CopyTo(response, 52);
        SHA256.HashData(certificate).CopyTo(response, 68);
        response[100] = 5; response[101] = 3;
        var names = Encoding.ASCII.GetBytes("org-ahub");
        var accepted = QuicAdmissionV3Lab.Parse(response, names, nonce, certificate, "org-a", "hub",
            DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        Check(accepted.Port == 7 && accepted.Vlan == 10 && accepted.Revision == 9 &&
              accepted.Mac.Span.SequenceEqual(new byte[] { 2, 0, 0, 0, 0, 1 }) &&
              accepted.SessionId.Length == 16, "KVA3 binding decoded");
        var fiveSecondsBefore = DateTimeOffset.FromUnixTimeSeconds(checked((long)future - 5));
        Check(accepted.LeaseTtlAt(fiveSecondsBefore, SessionLeaseProtocolLab.MaximumTtl) == 40_000_000,
            "lease exceeds policy lifetime less dispatch margin");
        Check(accepted.LeaseTtlAt(fiveSecondsBefore.AddMilliseconds(500), SessionLeaseProtocolLab.MaximumTtl) == 35_000_000,
            "fractional seconds must be accounted for");
        Check(accepted.LeaseTtlAt(fiveSecondsBefore.AddMinutes(-1), SessionLeaseProtocolLab.MaximumTtl) == SessionLeaseProtocolLab.MaximumTtl,
            "lease exceeds requested maximum");
        Reject(() => accepted.LeaseTtlAt(DateTimeOffset.FromUnixTimeSeconds(checked((long)future - 1)), SessionLeaseProtocolLab.MaximumTtl));
        Reject(() => accepted.LeaseTtlAt(DateTimeOffset.FromUnixTimeSeconds(checked((long)future)), SessionLeaseProtocolLab.MaximumTtl));
        Reject(() => accepted.LeaseTtlAt(DateTimeOffset.FromUnixTimeSeconds(-1), SessionLeaseProtocolLab.MaximumTtl));
        foreach (var offset in new[] { 0, 4, 5, 6, 8, 24, 68, 100 })
        {
            var tampered = (byte[])response.Clone(); tampered[offset] ^= 0x01;
            Reject(() => QuicAdmissionV3Lab.Parse(tampered, names, nonce, certificate, "org-a", "hub",
                DateTimeOffset.UtcNow.ToUnixTimeSeconds()));
        }
        foreach (var (offset, length) in new[] { (30, 2), (32, 4), (36, 8), (52, 16) })
        {
            var zeroed = (byte[])response.Clone();
            zeroed.AsSpan(offset, length).Clear();
            Reject(() => QuicAdmissionV3Lab.Parse(zeroed, names, nonce, certificate, "org-a", "hub", 0));
        }
        Reject(() => QuicAdmissionV3Lab.Parse(response, names, nonce, certificate, "org-b", "hub", 0));
        Reject(() => QuicAdmissionV3Lab.Parse(response, names, nonce, certificate, "org-a", "hub",
            checked((long)future)));
        Reject(() => QuicAdmissionV3Lab.Parse(response, names, nonce, new byte[] { 3 }, "org-a", "hub", 0));
        Console.WriteLine("OK: KVP3 request and authenticated-server binding vectors, tamper and expiry refusals (no handshake)");
    }
}
