using System.Buffers.Binary;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Kermaria.Agent;

internal static class LocalTests
{
    internal static async Task RunAsync()
    {
        byte[] nonce = Enumerable.Repeat((byte)1, 16).ToArray(), cert = [1, 2, 3];
        byte[] reply = new byte[102], names = Encoding.ASCII.GetBytes("lab-orglab");
        "KVA3"u8.CopyTo(reply); reply[4] = 3; reply[5] = 1; nonce.CopyTo(reply, 8);
        byte[] mac = [2, 0, 0, 0, 0, 2]; mac.CopyTo(reply, 24);
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(30), 10);
        BinaryPrimitives.WriteUInt32BigEndian(reply.AsSpan(32), 2);
        BinaryPrimitives.WriteUInt64BigEndian(reply.AsSpan(36), 1);
        BinaryPrimitives.WriteUInt64BigEndian(reply.AsSpan(44), (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 120);
        reply[52] = 1; SHA256.HashData(cert).CopyTo(reply, 68); reply[100] = 7; reply[101] = 3;
        var parsed = QuicAdmissionV3Lab.Parse(reply, names, nonce, cert, "lab-org", "lab", DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        if (parsed.Port != 2 || parsed.Vlan != 10 || !parsed.Mac.Span.SequenceEqual(mac)) throw new Exception("KVP3 décodage incorrect");
        reply[8] ^= 1;
        try { _ = QuicAdmissionV3Lab.Parse(reply, names, nonce, cert, "lab-org", "lab", DateTimeOffset.UtcNow.ToUnixTimeSeconds()); throw new Exception("Nonce altéré accepté"); }
        catch (AuthenticationException) { }
        using var stream = new MemoryStream();
        using var codec = new QuicFrameCodecLab(stream, ownsStream: false);
        byte[] frame = [.. Enumerable.Range(0, 60).Select(i => (byte)i)];
        await codec.WriteAsync(frame, CancellationToken.None); stream.Position = 0;
        var received = await codec.ReadAsync(CancellationToken.None);
        if (!frame.SequenceEqual(received)) throw new Exception("Cadrage incorrect");
        Console.WriteLine("PASS_LOCAL: KVP3, nonce altéré refusé, cadrage; aucun réseau ni pilote");
    }
}
