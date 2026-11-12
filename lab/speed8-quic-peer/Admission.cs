using System.Buffers.Binary;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;

internal static class Admission
{
    internal static async Task Serve(Stream stream, Policy p, CancellationToken token, Action<string>? stage = null)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token); deadline.CancelAfter(TimeSpan.FromSeconds(5));
        stage?.Invoke("admission_header");
        byte[] h = new byte[24]; await stream.ReadExactlyAsync(h, deadline.Token);
        if (!h.AsSpan(0, 4).SequenceEqual("KVP3"u8)) throw new PeerFailure("kvp3_magic");
        if (BinaryPrimitives.ReadUInt16BigEndian(h.AsSpan(4)) != 3) throw new PeerFailure("kvp3_version");
        if (h[6] is 0 or > 64 || h[7] is 0 or > 64) throw new PeerFailure("kvp3_name_length");
        if (h.AsSpan(8, 16).IndexOfAnyExcept((byte)0) < 0) throw new PeerFailure("kvp3_zero_nonce");
        stage?.Invoke("admission_names");
        byte[] names = new byte[h[6] + h[7]]; await stream.ReadExactlyAsync(names, deadline.Token);
        if (!names.AsSpan(0, h[6]).SequenceEqual(Encoding.ASCII.GetBytes(p.Organization))) throw new PeerFailure("organization_mismatch");
        if (!names.AsSpan(h[6]).SequenceEqual(Encoding.ASCII.GetBytes(p.Hub))) throw new PeerFailure("hub_mismatch");
        stage?.Invoke("admission_policy");
        try { p.Validate(); } catch (AuthenticationException) { throw new PeerFailure("policy_invalid_or_expired"); }
        byte[] reply = new byte[102 + names.Length]; "KVA3"u8.CopyTo(reply); reply[4] = 3; reply[5] = 1;
        h.AsSpan(8, 16).CopyTo(reply.AsSpan(8)); Convert.FromHexString(p.ClientMac).CopyTo(reply, 24);
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(30), p.Vlan); BinaryPrimitives.WriteUInt32BigEndian(reply.AsSpan(32), p.Port);
        BinaryPrimitives.WriteUInt64BigEndian(reply.AsSpan(36), p.Revision); BinaryPrimitives.WriteUInt64BigEndian(reply.AsSpan(44), (ulong)p.ExpiresAtUnixSeconds);
        RandomNumberGenerator.Fill(reply.AsSpan(52, 16)); if (reply.AsSpan(52, 16).IndexOfAnyExcept((byte)0) < 0) throw new PeerFailure("session_id_zero");
        Convert.FromHexString(p.ClientSha256).CopyTo(reply, 68); reply[100] = h[6]; reply[101] = h[7]; names.CopyTo(reply, 102);
        stage?.Invoke("admission_response"); await stream.WriteAsync(reply, deadline.Token);
    }
}
