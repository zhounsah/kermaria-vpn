using System.Buffers.Binary;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;

namespace Kermaria.Agent;

// KVA5 is an assertion from the authenticated server, not a signed policy.
internal static class CertificateAdmissionV5
{
    internal static async Task<QuicAdmissionV3Lab> AdmitAsync(Stream stream, string organization, string hub,
        byte layer, ReadOnlyMemory<byte> clientCertificateDer, CancellationToken stop)
    {
        byte[] org = Encoding.UTF8.GetBytes(organization), hubBytes = Encoding.UTF8.GetBytes(hub);
        if (layer is not (2 or 3) || org.Length is < 1 or > 64 || hubBytes.Length is < 1 or > 64 ||
            clientCertificateDer.IsEmpty || !ValidId(organization) || !ValidId(hub))
            throw new InvalidDataException("Demande KVP5 invalide");
        byte[] nonce;
        do { nonce = RandomNumberGenerator.GetBytes(16); } while (nonce.All(b => b == 0));
        byte[] request = new byte[25 + org.Length + hubBytes.Length];
        "KVP5"u8.CopyTo(request); BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(4), 5);
        request[6] = layer; request[7] = (byte)org.Length; request[8] = (byte)hubBytes.Length;
        nonce.CopyTo(request, 9); org.CopyTo(request, 25); hubBytes.CopyTo(request, 25 + org.Length);
        await stream.WriteAsync(request, stop).ConfigureAwait(false);
        byte[] response = new byte[101];
        await stream.ReadExactlyAsync(response, stop).ConfigureAwait(false);
        if (!response.AsSpan(0, 4).SequenceEqual("KVA5"u8) || BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(4)) != 5 ||
            response[6] != layer || response[7] != org.Length || response[8] != hubBytes.Length ||
            !CryptographicOperations.FixedTimeEquals(response.AsSpan(9, 16), nonce) ||
            !CryptographicOperations.FixedTimeEquals(response.AsSpan(69, 32), SHA256.HashData(clientCertificateDer.Span)))
            throw new AuthenticationException("Réponse KVP5 invalide");
        byte[] names = new byte[org.Length + hubBytes.Length];
        await stream.ReadExactlyAsync(names, stop).ConfigureAwait(false);
        if (!names.AsSpan(0, org.Length).SequenceEqual(org) || !names.AsSpan(org.Length).SequenceEqual(hubBytes))
            throw new AuthenticationException("Périmètre KVP5 différent");
        return QuicAdmissionV3Lab.FromV4(response.AsSpan(63, 6).ToArray(), response.AsSpan(25, 16).ToArray(),
            BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(61, 2)), BinaryPrimitives.ReadUInt32BigEndian(response.AsSpan(57, 4)),
            BinaryPrimitives.ReadUInt64BigEndian(response.AsSpan(41, 8)), BinaryPrimitives.ReadUInt64BigEndian(response.AsSpan(49, 8)), organization, hub);
    }
    private static bool ValidId(string id) => id.All(c => c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '-' or '_');
}
