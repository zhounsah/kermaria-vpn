using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;

namespace Kermaria.Agent;

// The credential is owned by one connection attempt and erased on disposal.
internal sealed class DirectoryCredential(byte[] username, byte[] password) : IDisposable
{
    internal byte[] Username { get; } = username;
    internal byte[] Password { get; } = password;
    public void Dispose() { CryptographicOperations.ZeroMemory(Username); CryptographicOperations.ZeroMemory(Password); }
}

internal static class DirectoryAdmissionV4
{
    private static readonly UTF8Encoding Utf8 = new(false, true);

    internal static async Task<QuicAdmissionV3Lab> AdmitAsync(Stream stream, string? organization, string hub,
        byte layer, DirectoryCredential credential, CancellationToken stop)
    {
        byte[] org = organization is null ? [] : Utf8.GetBytes(organization);
        byte[] hubBytes = Utf8.GetBytes(hub);
        byte[] user = credential.Username, pass = credential.Password;
        if (layer is not (2 or 3) || (organization is null ? layer != 2 : org.Length is < 1 or > 64) || hubBytes.Length is < 1 or > 64 ||
            user.Length is < 1 or > 512 || pass.Length is < 1 or > 1024)
            throw new InvalidDataException("Demande KVP4 invalide");
        // Validate UTF-8 before writing any credential to the authenticated channel.
        _ = Utf8.GetCharCount(user); _ = Utf8.GetCharCount(pass);
        byte[] nonce;
        do { nonce = RandomNumberGenerator.GetBytes(16); } while (nonce.All(b => b == 0));
        byte[] request = new byte[29 + org.Length + hubBytes.Length + user.Length + pass.Length];
        try
        {
            "KVP4"u8.CopyTo(request); BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(4), 4);
            request[6] = layer; request[7] = (byte)org.Length; request[8] = (byte)hubBytes.Length;
            BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(9), (ushort)user.Length);
            BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(11), (ushort)pass.Length);
            nonce.CopyTo(request, 13); int offset = 29;
            org.CopyTo(request, offset); offset += org.Length; hubBytes.CopyTo(request, offset); offset += hubBytes.Length;
            user.CopyTo(request, offset); offset += user.Length; pass.CopyTo(request, offset);
            await stream.WriteAsync(request, stop).ConfigureAwait(false);
        }
        finally { CryptographicOperations.ZeroMemory(request); credential.Dispose(); }

        byte[] response = new byte[101];
        await stream.ReadExactlyAsync(response, stop).ConfigureAwait(false);
        if (!response.AsSpan(0, 4).SequenceEqual("KVA4"u8) || BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(4)) != 4 ||
            response[6] != layer || response[7] is < 1 or > 64 ||
            (organization is not null && response[7] != org.Length) || response[8] != hubBytes.Length ||
            !CryptographicOperations.FixedTimeEquals(response.AsSpan(9, 16), nonce) ||
            response.AsSpan(69, 32).ToArray().All(b => b == 0))
            throw new AuthenticationException("Réponse KVP4 invalide");
        int returnedLength = response[7];
        byte[] names = new byte[returnedLength + hubBytes.Length];
        await stream.ReadExactlyAsync(names, stop).ConfigureAwait(false);
        string returnedOrganization = Utf8.GetString(names, 0, returnedLength);
        if (!L3ActiveProfiles.ValidId(returnedOrganization) ||
            (organization is not null && !names.AsSpan(0, returnedLength).SequenceEqual(org)) ||
            !names.AsSpan(returnedLength).SequenceEqual(hubBytes))
            throw new AuthenticationException("Périmètre KVP4 différent");
        return QuicAdmissionV3Lab.FromV4(response.AsSpan(63, 6).ToArray(), response.AsSpan(25, 16).ToArray(),
            BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(61, 2)), BinaryPrimitives.ReadUInt32BigEndian(response.AsSpan(57, 4)),
            BinaryPrimitives.ReadUInt64BigEndian(response.AsSpan(41, 8)), BinaryPrimitives.ReadUInt64BigEndian(response.AsSpan(49, 8)),
            returnedOrganization, hub, new DirectoryAdmissionIdentity(layer,
                ImmutableArray.Create(response, 69, 32), ImmutableArray.CreateRange(nonce)));
    }
}
