using System.Buffers.Binary;
using System.Text;
using Kermaria.NativeGateway.Transport;

internal static class MsChapV2Tests
{
    internal static int Run()
    {
        int count = 0;
        void Check(bool condition, string name) { if (!condition) throw new Exception("MS-CHAPv2: " + name); count++; }
        // RFC 2759 section 9, example values (the public example password is not a credential).
        byte[] auth = Convert.FromHexString("5B5D7C7D7B3F2F3E3C2C602132262628");
        byte[] peer = Convert.FromHexString("21402324255E262A28295F2B3A337C7E");
        byte[] nt = Convert.FromHexString("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF");
        byte[] name = Encoding.ASCII.GetBytes("User");
        byte[] response = new byte[54 + name.Length];
        response[0] = 2; response[1] = 7; BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(2), (ushort)response.Length); response[4] = 49;
        peer.CopyTo(response, 5); nt.CopyTo(response, 29); name.CopyTo(response, 54);
        bool Verify(byte[] p, byte[]? user = null, string password = "clientPass", byte id = 7, byte[]? challenge = null) =>
            MsChapV2.TryVerify(p, id, challenge ?? auth, user ?? name, password.AsSpan(), out _);
        Check(MsChapV2.TryVerify(response, 7, auth, name, "clientPass".AsSpan(), out var success), "RFC 2759 NT response");
        Check(success[0] == 3 && success[1] == 7 && BinaryPrimitives.ReadUInt16BigEndian(success.AsSpan(2)) == 46 &&
            Encoding.ASCII.GetString(success.AsSpan(4)) == "S=407A5589115FD0D6209F510FE9C04566932CDA56", "RFC 2759 authenticator response");
        Check(!Verify(response, password: "wrong"), "wrong password");
        Check(!Verify(response, id: 8), "wrong identifier");
        Check(!Verify(response, user: Encoding.ASCII.GetBytes("user")), "exact case identity");
        Check(!Verify(response, challenge: new byte[16]), "wrong challenge");
        foreach (int offset in new[] { 0, 2, 3, 4, 5, 21, 28, 29, 52, 53, 54 })
        {
            byte[] bad = (byte[])response.Clone(); bad[offset] ^= 1;
            Check(!Verify(bad), "mutated byte " + offset);
        }
        for (int length = 0; length < response.Length; length++) Check(!Verify(response[..length]), "truncation " + length);
        Check(!Verify([.. response, 0]), "trailing data");
        Check(!Verify(new byte[54 + MsChapV2.MaxNameBytes + 1]), "oversized response");
        byte[] domainName = Encoding.ASCII.GetBytes("DOMAIN\\User");
        byte[] domainPacket = new byte[54 + domainName.Length]; response.AsSpan(0, 54).CopyTo(domainPacket);
        domainName.CopyTo(domainPacket, 54); BinaryPrimitives.WriteUInt16BigEndian(domainPacket.AsSpan(2), (ushort)domainPacket.Length);
        Check(Verify(domainPacket, domainName), "domain excluded from challenge hash");
        Check(!Verify(domainPacket), "domain identity must match exactly");
        byte[] packet = MsChapV2.CreateChallenge(19, "server"u8, out byte[] generated);
        Check(packet.Length == 27 && packet[0] == 1 && packet[1] == 19 && packet[4] == 16 &&
            BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(2)) == packet.Length && packet.AsSpan(5, 16).SequenceEqual(generated), "challenge packet");
        MsChapV2.CreateChallenge(19, "server"u8, out byte[] generated2);
        Check(!generated.AsSpan().SequenceEqual(generated2), "fresh challenges");
        bool rejected = false;
        try { MsChapV2.CreateChallenge(0, new byte[257], out _); } catch (ArgumentException) { rejected = true; }
        Check(rejected, "bounded challenge name");
        rejected = false;
        try { MsChapV2.TryVerify(response, 7, auth, name, new string('x', 257), out _); } catch (ArgumentException) { rejected = true; }
        Check(rejected, "bounded credential");
        rejected = false;
        try { MsChapV2.TryVerify(response, 7, auth.AsSpan(0, 15), name, "clientPass", out _); } catch (ArgumentException) { rejected = true; }
        Check(rejected, "exact challenge size");
        Check(!MsChapV2.TryVerify(response, 7, auth, name, "wrong".AsSpan(), out byte[] denied) && denied.Length == 0, "no proof on failure");
        return count;
    }
}
