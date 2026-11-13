using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;

namespace Kermaria.Agent;

// KVL1 is a broker assertion, not an authorization or proof of live pumps.
internal sealed record ReadinessRequestLab(ulong Luid, ulong Generation, ulong Epoch,
    byte[] LeaseNonce, byte[] SessionId);
internal readonly record struct CandidateEpochLab(ulong Epoch, ulong Generation, ulong Deadline);

// Target KVL0 v1 from dc0de1e: decoding alone grants no authority. The live
// driver neither emits this response nor advertises a capability for it.
internal sealed class ReadinessAckLab : IDisposable
{
    internal const int Size = 80;
    private readonly byte[] bytes;
    private int disposed;
    internal ulong AdmissionNumber { get; }
    private ReadinessAckLab(ReadOnlySpan<byte> response)
    {
        bytes = response.ToArray();
        AdmissionNumber = BinaryPrimitives.ReadUInt64LittleEndian(response[72..]);
    }
    internal static ReadinessAckLab Parse(ReadOnlySpan<byte> response, uint returned,
        ReadinessRequestLab expected, ulong deadline, ulong number = 0)
    {
        Validate(response, returned, expected, deadline, number);
        return new(response);
    }
    private static void Validate(ReadOnlySpan<byte> response, uint returned,
        ReadinessRequestLab expected, ulong deadline, ulong number)
    {
        ArgumentNullException.ThrowIfNull(expected);
        if (returned != Size || response.Length != Size || !response[..4].SequenceEqual("KVL0"u8) ||
            response[4] != 1 || response[5] != 0 || response[6] != 0 || response[7] != 0 ||
            expected.Luid == 0 || expected.Generation == 0 || expected.Epoch == 0 || deadline == 0 ||
            expected.LeaseNonce is not { Length: 16 } || !expected.LeaseNonce.Any(b => b != 0) ||
            expected.SessionId is not { Length: 16 } || !expected.SessionId.Any(b => b != 0) ||
            BinaryPrimitives.ReadUInt64LittleEndian(response[8..]) != expected.Luid ||
            BinaryPrimitives.ReadUInt64LittleEndian(response[16..]) != expected.Generation ||
            BinaryPrimitives.ReadUInt64LittleEndian(response[24..]) != expected.Epoch ||
            !CryptographicOperations.FixedTimeEquals(response.Slice(32, 16), expected.LeaseNonce) ||
            !CryptographicOperations.FixedTimeEquals(response.Slice(48, 16), expected.SessionId) ||
            BinaryPrimitives.ReadUInt64LittleEndian(response[64..]) != deadline ||
            BinaryPrimitives.ReadUInt64LittleEndian(response[72..]) == 0 ||
            (number != 0 && BinaryPrimitives.ReadUInt64LittleEndian(response[72..]) != number))
            throw new InvalidDataException("ACK KVL0 invalide, périmé ou d'une autre admission");
    }
    internal void Verify(ReadinessRequestLab expected, ulong deadline, ulong number)
    {
        if (Volatile.Read(ref disposed) != 0) throw new ObjectDisposedException(nameof(ReadinessAckLab));
        Validate(bytes, Size, expected, deadline, number);
    }
    public void Dispose()
    { if (Interlocked.Exchange(ref disposed, 1) == 0) CryptographicOperations.ZeroMemory(bytes); }
}

internal static class ReadinessContractLab
{
    internal const int Size = 72;
    internal const uint Ioctl = (0x22u << 16) | (2u << 14) | (0x809u << 2);
    internal const uint QueryIoctl = (0x22u << 16) | (3u << 14) | (0x80au << 2);
    internal static byte[] EncodeEpochQuery(ReadOnlySpan<byte> nonce)
    {
        if (nonce.Length != 16 || !Nonzero(nonce)) throw new ArgumentException("Nonce KVE1 invalide");
        var request = new byte[24]; "KVE1"u8.CopyTo(request); request[4] = 1; nonce.CopyTo(request.AsSpan(8));
        return request;
    }
    // WIP A: success is only a momentary snapshot and may already be stale.
    // Require the exact active lease identity; this never authorizes data or a link.
    internal static CandidateEpochLab ParseEpochResponse(ReadOnlySpan<byte> input, uint returned,
        ulong expectedGeneration, ulong expectedDeadline)
    {
        if (returned != 32 || input.Length != 32 || !input[..4].SequenceEqual("KVE0"u8) ||
            input[4] != 1 || input[5] != 0 || input[6] != 0 || input[7] != 0 ||
            expectedGeneration == 0 || expectedDeadline == 0) throw new InvalidDataException("Réponse KVE0 invalide");
        var epoch = BinaryPrimitives.ReadUInt64LittleEndian(input[8..]);
        var generation = BinaryPrimitives.ReadUInt64LittleEndian(input[16..]);
        var deadline = BinaryPrimitives.ReadUInt64LittleEndian(input[24..]);
        if (epoch == 0 || generation != expectedGeneration || deadline != expectedDeadline)
            throw new InvalidDataException("Instantané KVE0 périmé ou incohérent");
        return new(epoch, generation, deadline);
    }
    internal static byte[] Encode(ulong luid, ulong generation, ulong epoch,
        ReadOnlySpan<byte> leaseNonce, ReadOnlySpan<byte> sessionId)
    {
        if (luid == 0 || generation == 0 || epoch == 0 || leaseNonce.Length != 16 || sessionId.Length != 16 ||
            !Nonzero(leaseNonce) || !Nonzero(sessionId)) throw new ArgumentException("Identité KVL1 invalide");
        var output = new byte[Size];
        "KVL1"u8.CopyTo(output); output[4] = 1;
        BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(8), luid);
        BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(16), generation);
        BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(24), epoch);
        leaseNonce.CopyTo(output.AsSpan(32)); sessionId.CopyTo(output.AsSpan(48)); output[64] = 7;
        return output;
    }

    internal static ReadinessRequestLab Parse(ReadOnlySpan<byte> input)
    {
        if (input.Length != Size || !input[..4].SequenceEqual("KVL1"u8) || input[4] != 1 ||
            input[5] != 0 || input[6] != 0 || input[7] != 0 || input[64] != 7 ||
            !input[65..72].SequenceEqual(new byte[7])) throw new InvalidDataException("Format KVL1 invalide");
        var luid = BinaryPrimitives.ReadUInt64LittleEndian(input[8..]);
        var generation = BinaryPrimitives.ReadUInt64LittleEndian(input[16..]);
        var epoch = BinaryPrimitives.ReadUInt64LittleEndian(input[24..]);
        if (luid == 0 || generation == 0 || epoch == 0 || !Nonzero(input.Slice(32,16)) || !Nonzero(input.Slice(48,16)))
            throw new InvalidDataException("Identité KVL1 invalide");
        return new(luid, generation, epoch, input.Slice(32,16).ToArray(), input.Slice(48,16).ToArray());
    }
    private static bool Nonzero(ReadOnlySpan<byte> value)
    { foreach (var b in value) if (b != 0) return true; return false; }

    // KVL0 has a target layout, but KVC1 still advertises no capability for it.
    // An empty success response is not an ACK. Never call the sender.
    internal static void Negotiate(ReadOnlySpan<byte> capabilities, Action<byte[]> send)
    {
        ArgumentNullException.ThrowIfNull(send);
        if (!capabilities.SequenceEqual("KVC1\u0001\0\0\0\0\0\0\0\0\0\0\0"u8))
            throw new InvalidDataException("Capacités KVC1 inconnues");
        throw new NotSupportedException("Capacité versionnée KVL0 non annoncée");
    }
    internal static ReadinessAckLab RequireAck(ReadOnlySpan<byte> response)
    {
        if (!response.IsEmpty) throw new InvalidDataException("Accusé KVL1 inconnu");
        throw new NotSupportedException("Profil ACK KVL0 non négocié");
    }
}
